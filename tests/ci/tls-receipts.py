"""Real TLS checks against a disposable loopback HTTP server, never public DNS."""
import http.server, pathlib, ssl, subprocess, sys, tempfile, threading

with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    hosts=["example.test", "caddy.example.test"]
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=example.test","-addext","subjectAltName=DNS:example.test,DNS:caddy.example.test",
                    "-keyout",str(p/"key.pem"),"-out",str(p/"ca.pem")],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body=b"synthetic response"
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        def log_message(self,*_): pass
    server=http.server.HTTPServer(("127.0.0.1",0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(p/"ca.pem",p/"key.pem")
    server.socket=context.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        port=server.server_port
        def curl(host,trust=True):
            args=["curl","--noproxy","*","--proto","=https","--connect-timeout","3","--max-time","8","--fail","--silent","--show-error","--output","/dev/null",
                  "--resolve",f"{host}:{port}:127.0.0.1","--write-out",f"{host} %{{remote_ip}} %{{ssl_verify_result}} %{{http_code}}\\n",f"https://{host}:{port}/"]
            if trust:args[1:1]=["--cacert",str(p/"ca.pem")]
            return subprocess.run(args,capture_output=True,text=True,timeout=10)
        lines=[]
        for host in hosts:
            r=curl(host);assert r.returncode==0 and r.stdout.strip()==f"{host} 127.0.0.1 0 200",r.stderr
            lines.append(r.stdout.strip())
        assert curl("unexpected.test").returncode!=0
        assert curl(hosts[0],False).returncode!=0
        pathlib.Path(sys.argv[1]).write_text("\n".join(lines)+"\n")
        print("PASS trusted local TLS identity for both SANs; wrong host / unknown CA rejected; no DNS touched")
    finally:
        server.shutdown();server.server_close();thread.join()
