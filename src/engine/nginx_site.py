"""Remote, least-scope Nginx adapter. Only redacted decisions/receipts on stdout.

No raw nginx config, key, certificate, response body or unrelated site data is
returned by discovery. A full Nginx configuration is parsed on its own host.
All commands run on an explicitly authorized SSH host (root required for web).
"""
import contextlib
import fcntl
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

MAX_CONFIG = 4 * 1024 * 1024
MAX_PEM = 1024 * 1024
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
OP = re.compile(r"[a-f0-9]{24}$")
HEADERS = {
    "Host": "$host",
    "X-Real-IP": "$remote_addr",
    "X-Forwarded-For": "$proxy_add_x_forwarded_for",
    "X-Forwarded-Proto": "$scheme",
}
class Block(Exception):
    """Fixed, redacted failure reason. Never include a subprocess error."""

class InstallFailure(Block):
    def __init__(self,message,rollback):
        super().__init__(message)
        self.rollback=rollback


def need(condition, reason):
    if not condition:
        raise Block(reason)


def command(*args, timeout=30, stdin=None):
    try:
        p = subprocess.run(args, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, check=True, timeout=timeout)
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        raise Block("required command failed (details kept on host)") from None


def domain_name(s):
    need(isinstance(s, str) and DOMAIN.fullmatch(s), "only one literal DNS hostname is supported")
    return s


def operation(s):
    need(isinstance(s, str) and OP.fullmatch(s), "invalid operation identity")
    return s


def valid_port(value):
    need(type(value) is int and 1 <= value <= 65535, "invalid upstream port")
    return value


def trusted_dir(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "indirect infrastructure directory unsupported")
    for p in (path, *path.parents):
        m = p.stat()
        need(stat.S_ISDIR(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022,
             "infrastructure directory is not root-owned and protected")
    return path


def secure_file(path, private=False):
    """Read an already selected regular file from a trusted root directory."""
    path = Path(path)
    trusted_dir(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        m = os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid == 0 and not m.st_mode & (0o077 if private else 0o022)
             and 0 < m.st_size <= MAX_PEM, "certificate/key ownership, permissions or size unsupported")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_PEM + 1)
        need(len(data) == m.st_size, "certificate file changed while reading")
        return data
    finally:
        os.close(fd)


def lineage(name):
    """Only direct Certbot live symlinks into the selected certificate archive."""
    domain_name(name) if not name.startswith("dockshift-") else operation(name[len("dockshift-"):])
    live = trusted_dir(Path("/etc/letsencrypt/live") / name)
    archive = trusted_dir(Path("/etc/letsencrypt/archive") / name)
    paths = []
    for stem, private in (("fullchain", False), ("privkey", True)):
        p = live / (stem + ".pem")
        real = p.resolve(strict=True)
        need(p.is_symlink() and real.parent == archive and re.fullmatch(stem + r"[0-9]+\.pem", real.name),
             "certificate is not a dedicated Certbot lineage")
        secure_file(real, private)
        paths.append(real)
    return paths


def certificate_pair(cert, key, domain, minimum_valid=604800):
    domain_name(domain)
    san = command("openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName").decode("ascii").splitlines()
    need(len(san) >= 2 and "".join(san[1:]).strip() == "DNS:" + domain,
         "certificate must have exactly the selected non-wildcard DNS SAN")
    command("openssl", "x509", "-in", str(cert), "-checkend", str(minimum_valid), "-noout")
    command("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
            "-untrusted", str(cert), str(cert))
    a = command("openssl", "x509", "-in", str(cert), "-pubkey", "-noout")
    b = command("openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout")
    need(a == b, "certificate and private key do not match")
    leaf = command("openssl", "x509", "-in", str(cert), "-outform", "DER")
    return hashlib.sha256(leaf).hexdigest()


def tokens(text):
    """Strict small Nginx lexer; refuses malformed/ambiguous syntax."""
    out, current, q, i = [], "", None, 0
    while i < len(text):
        c = text[i]
        if q:
            if c == "\\":
                i += 1
                need(i < len(text), "unsupported nginx quoting")
                current += text[i]
            elif c == q:
                q = None
            else:
                current += c
        elif c in "\"'":
            q = c
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif c in "{};":
            if current:
                out.append(current)
                current = ""
            out.append(c)
        elif c.isspace():
            if current:
                out.append(current)
                current = ""
        elif c == "\\":
            i += 1
            need(i < len(text), "unsupported nginx escaping")
            current += text[i]
        else:
            current += c
        i += 1
    need(q is None and not current, "unrecognized nginx syntax")
    return out


def parse(text):
    toks = tokens(text)
    def block(i, level):
        need(level < 64, "nginx config nesting unsupported")
        nodes = []
        while i < len(toks):
            if toks[i] == "}":
                need(level > 0, "unmatched nginx brace")
                return nodes, i + 1
            name = toks[i]
            need(name not in (";", "{", "}"), "malformed nginx directive")
            i += 1
            args = []
            while i < len(toks) and toks[i] not in "{};":
                args.append(toks[i])
                i += 1
            need(i < len(toks) and toks[i] != "}", "incomplete nginx directive")
            if toks[i] == "{":
                child, i = block(i + 1, level + 1)
            else:
                child = None
                i += 1
            nodes.append((name, args, child))
        need(level == 0, "unclosed nginx block")
        return nodes, i
    return block(0, 0)[0]


def walk(nodes):
    for node in nodes:
        yield node
        if node[2] is not None:
            yield from walk(node[2])


def nginx_config():
    raw = command("nginx", "-T")
    need(len(raw) <= MAX_CONFIG, "nginx configuration too large")
    text = raw.decode("utf-8")
    # nginx -T prints each selected included file exactly once. Parse sections
    # independently, rather than copying the text or guessing include order.
    parts = re.split(r"^# configuration file [^\n]+:\s*$", text, flags=re.M)
    need(len(parts) >= 2, "cannot inspect effective nginx configuration")
    return [node for section in parts[1:] for node in parse(section)]


def args_for(nodes, name):
    return [args for k,args,child in nodes if k == name and child is None]


def validate_global(nodes):
    for name,args,child in walk(nodes):
        if name in ("stream", "ssl_preread", "proxy_protocol") or (name == "listen" and "proxy_protocol" in args):
            raise Block("nginx stream/SNI/PROXY protocol requires Advanced")


# Effective dumps expose included files as separate sections. Inspect direct
# HTTP-level nodes and the separately dumped top-level include nodes. An
# inherited access/auth/rewrite/proxy directive can affect a seemingly
# simple location even when not present in the selected vhost. Refuse it.
SAFE_HTTP = {
    "include","server","types","log_format","map","geo","upstream",
    "sendfile","tcp_nopush","tcp_nodelay","types_hash_max_size","types_hash_bucket_size",
    "default_type","access_log","error_log","gzip","gzip_vary","gzip_proxied",
    "gzip_comp_level","gzip_buffers","gzip_http_version","gzip_types",
    "server_tokens","keepalive_timeout","keepalive_requests",
    "server_names_hash_bucket_size","server_names_hash_max_size",
    "ssl_protocols","ssl_prefer_server_ciphers","ssl_ciphers","ssl_session_cache",
    "ssl_session_timeout","ssl_session_tickets","ssl_dhparam",
}
MAIN_ONLY = {"user","worker_processes","worker_rlimit_nofile","pid","load_module","events","http",
             "daemon","master_process","worker_cpu_affinity","worker_priority","working_directory"}
def validate_inheritance(nodes):
    # Some includes are dumped at file scope although included under a server
    # (Certbot standard TLS options). All accepted TLS directives above are
    # constrained again at the matched site; arbitrary includes fail closed.
    for name,args,child in nodes:
        if name=="http":
            need(child is not None,"invalid nginx http context")
            for k,a,c in child:
                need(k in SAFE_HTTP,"custom inherited HTTP directives require Advanced")
        elif name not in SAFE_HTTP and name not in MAIN_ONLY:
            raise Block("custom inherited/include HTTP directives require Advanced")


def names(server):
    return [arg.lower() for row in args_for(server, "server_name") for arg in row]


def listeners(server):
    return args_for(server, "listen")


def has_port_ref(node, ports):
    name,args,child = node
    if name not in ("proxy_pass","fastcgi_pass","grpc_pass","uwsgi_pass","scgi_pass","server","reverse_proxy"):
        return False
    return any(re.search(r"(?:localhost|127\.0\.0\.1|\[::1\]):" + str(p) + r"(?:[/;]|$)", value)
               for value in args for p in ports)


def matched_server(nodes, ports):
    servers = [child for k,args,child in walk(nodes) if k == "server" and child is not None]
    matches = [server for server in servers if any(has_port_ref(n,ports) for n in walk(server))]
    # A reference in an upstream/map/other context is not an ordinary vhost.
    refs = sum(has_port_ref(n,ports) for n in walk(nodes))
    in_servers = sum(sum(has_port_ref(n,ports) for n in walk(server)) for server in matches)
    need(refs == in_servers, "named upstream or indirect routing requires Advanced")
    if not matches:
        # A dynamic proxy or named upstream may hide a selected port.
        for n,args,_ in walk(nodes):
            if n == "proxy_pass" and any("$" in a or not re.fullmatch(r"https?://(?:127\.0\.0\.1|localhost|\[::1\]):[0-9]+(?:/[^ ]*)?",a) for a in args):
                raise Block("unresolved nginx upstream requires Advanced")
        return None
    need(len(matches)==1 and refs==1, "multiple/ambiguous proxy routes require Advanced")
    return matches[0], servers


def http_redirect(server, domain):
    # Plain redirect or exact Certbot-generated host conditional.
    need(names(server)==[domain], "multiple HTTP aliases require Advanced")
    ls = listeners(server)
    need(ls in ([["80"]],[["0.0.0.0:80"]]), "HTTP listen address/options require Advanced")
    plain = args_for(server,"return")
    if plain == [["301","https://$host$request_uri"]] or plain == [["308","https://$host$request_uri"]]:
        need(all(c is None and k in ("listen","server_name","return") for k,a,c in server), "HTTP directives require Advanced")
        return plain[0][0]
    cond = [n for n in server if n[0]=="if"]
    need(len(cond)==1 and plain==[["404"]] and cond[0][1]==["($host","=",domain+")"] and cond[0][2]==[("return",["301","https://$host$request_uri"],None)]
         and all(k in ("listen","server_name","if","return") for k,a,c in server), "HTTP redirect semantics require Advanced")
    return "301"


def source_shape(nodes, ports):
    match = matched_server(nodes, ports)
    if match is None:
        return None
    validate_global(nodes)
    validate_inheritance(nodes)
    site, servers = match
    ds = names(site)
    need(len(ds)==1, "multiple/wildcard server names require Advanced")
    domain = domain_name(ds[0])
    need(listeners(site) in ([["443","ssl"]],[["0.0.0.0:443","ssl"]]), "nonstandard TLS listener requires Advanced")
    expected = ["ssl_certificate","ssl_certificate_key"]
    for field, basename in zip(expected,("fullchain.pem","privkey.pem")):
        need(args_for(site,field)==[[f"/etc/letsencrypt/live/{domain}/{basename}"]],
             "only the selected dedicated Certbot certificate is supported")
    for name,args,child in site:
        if name in ("listen","server_name",*expected):
            need(child is None, "malformed site")
        elif name=="include":
            need(args==["/etc/letsencrypt/options-ssl-nginx.conf"] and child is None, "custom site includes require Advanced")
            # Validate selected include on real host; its contents are not copied.
            if Path(args[0]).is_file():
                allowed=("ssl_session_cache","ssl_session_timeout","ssl_session_tickets","ssl_protocols","ssl_prefer_server_ciphers","ssl_ciphers")
                need(all(k in allowed and c is None for k,a,c in parse(secure_file(args[0]).decode())),
                     "custom Certbot TLS include requires Advanced")
        elif name=="ssl_dhparam":
            need(args==["/etc/letsencrypt/ssl-dhparams.pem"] and child is None, "custom TLS settings require Advanced")
        elif name=="ssl_protocols":
            need(args==["TLSv1.2","TLSv1.3"] and child is None, "custom TLS protocol settings require Advanced")
        elif name=="location":
            need(args==["/"] and child is not None, "multiple/custom locations require Advanced")
        else:
            raise Block("custom site directives require Advanced")
    locs = [c for k,a,c in site if k=="location"]
    need(len(locs)==1, "multiple locations require Advanced")
    loc=locs[0]
    passes=args_for(loc,"proxy_pass")
    need(len(passes)==1 and len(passes[0])==1, "ambiguous upstream")
    endpoint=re.fullmatch(r"http://127\.0\.0\.1:([0-9]+)",passes[0][0])
    need(endpoint is not None and int(endpoint.group(1)) in ports,"only a literal IPv4 loopback HTTP upstream is supported")
    old_port=int(endpoint.group(1))
    headers=[]
    http11=False
    for name,args,child in loc:
        need(child is None, "nested proxy location requires Advanced")
        if name=="proxy_pass":
            continue
        if name=="proxy_http_version":
            need(args==["1.1"] and not http11, "custom upstream HTTP version requires Advanced")
            http11=True
        elif name=="proxy_set_header":
            need(len(args)==2 and HEADERS.get(args[0])==args[1] and args[0] not in headers,
                 "custom proxy header requires Advanced")
            headers.append(args[0])
        else:
            raise Block("custom proxy directives require Advanced")
    redirects=[s for s in servers if s is not site and domain in names(s)]
    need(len(redirects)==1, "dedicated HTTP redirect required")
    redirect=http_redirect(redirects[0],domain)
    return dict(domain=domain,source_port=old_port,headers=headers,http11=http11,redirect=redirect)


def address():
    fields = os.environ.get("SSH_CONNECTION", "").split()
    need(len(fields)==4, "cannot establish target address from SSH connection")
    ip = ipaddress.ip_address(fields[2])
    need(ip.version==4 and not ip.is_loopback and not ip.is_unspecified, "automatic routing requires a direct IPv4 SSH endpoint")
    return str(ip)


def fingerprint_at(domain, ip):
    # Python's default CA store and hostname validation; never disable TLS.
    ctx = ssl.create_default_context()
    with socket.create_connection((ip,443), timeout=12) as sock:
        with ctx.wrap_socket(sock,server_hostname=domain) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def origin(domain, ip, fingerprint, status=None):
    try:
        need(fingerprint_at(domain,ip)==fingerprint,"origin serves unexpected certificate")
        output=command("curl","--noproxy","*","--silent","--show-error","--max-time","12",
                       "--proto","=https","--resolve",f"{domain}:443:{ip}","-o","/dev/null",
                       "-w","%{http_code} %{ssl_verify_result}",f"https://{domain}/").decode("ascii")
        parts=output.split()
        need(len(parts)==2 and parts[1]=="0" and parts[0].isdigit(),"origin HTTPS verification failed")
        code=int(parts[0])
        need(200<=code<400 and (status is None or code==status),"origin HTTP status is unexpected")
        return code
    except (OSError,ssl.SSLError):
        raise Block("origin HTTPS connection or certificate validation failed") from None


def source(ports):
    if not ports:
        return {"site":None}
    if not shutil.which("nginx"):
        if shutil.which("caddy") or shutil.which("traefik"):
            return {"site":None,"blocker":"non-Nginx proxy requires Advanced"}
        return {"site":None}
    try:
        nodes=nginx_config()
        shape=source_shape(nodes,ports)
        if shape is None:
            return {"site":None}
        need(os.geteuid()==0, "automatic site handling requires root SSH")
        cert,key=lineage(shape["domain"])
        fp=certificate_pair(cert,key,shape["domain"])
        code=origin(shape["domain"],address(),fp)
        return {"site":dict(shape,fingerprint=fp,status=code)}
    except Block as e:
        return {"site":None,"blocker":str(e)}
    except Exception:
        return {"site":None,"blocker":"could not safely inspect source Nginx/certificate"}


def target(site, installed=None):
    need(os.geteuid()==0 and shutil.which("nginx") and shutil.which("curl") and shutil.which("openssl"),
         "target needs existing Nginx, curl, OpenSSL and root SSH; use Advanced")
    domain=domain_name(site["domain"])
    nodes=nginx_config()
    validate_global(nodes)
    validate_inheritance(nodes)
    # The standard HTTP conf.d include is required, not a guessed destination.
    includes=[args for name,args,child in walk(nodes) if name=="include" and child is None]
    http=[child for name,args,child in nodes if name=="http" and child is not None]
    need(len(http)==1 and ["/etc/nginx/conf.d/*.conf"] in args_for(http[0],"include"),
         "target Nginx lacks standard http conf.d include")
    need(includes.count(["/etc/nginx/conf.d/*.conf"])==1,"ambiguous target include")
    trusted_dir("/etc/nginx/conf.d")
    trusted_dir("/etc/nginx")
    trusted_dir("/var/lib")
    # A precise default server may coexist. Wildcard/regex names can alter
    # matching precedence; refuse rather than guessing unrelated routing.
    own_names=0
    for name,args,child in walk(nodes):
        if name=="server" and child is not None:
            for d in names(child):
                if d==domain:
                    if installed is None:
                        raise Block("target already has a site for selected domain")
                    own_names+=1
                    need(names(child)==[domain],"ambiguous installed routing names")
                if d.startswith("~") or "*" in d or d.startswith("."):
                    raise Block("target wildcard/regex routing requires Advanced")
    if installed is not None:
        need(own_names==2,"installed site is missing or conflicts with another vhost")
    # Existing shared web ports must be Nginx, not a VPN, stream router or app.
    for line in command("ss","-H","-ltnp").decode().splitlines():
        fields=line.split()
        local=4 if fields and fields[0] in ("tcp","udp") else 3
        if len(fields)>local and fields[local].rsplit(":",1)[-1] in ("80","443"):
            need('("nginx",' in line and not re.search(r'\("(?!(?:nginx)")[^"]+"',line),
                 "target 80/443 belongs to another process")
    # nginx -s reload does not start a service; require active normal master.
    pidfile=next((x for x in args_for(nodes,"pid") if len(x)==1),["/run/nginx.pid"])[0]
    need(pidfile in ("/run/nginx.pid","/var/run/nginx.pid","/run/nginx/nginx.pid"),
         "nonstandard Nginx master PID path")
    pid=int(Path(pidfile).read_text().strip())
    need(pid>1 and Path(f"/proc/{pid}/exe").resolve().name=="nginx", "target Nginx master is not active")
    command("nginx","-t")
    return {"target_ip":address()}


def emit_bundle(site):
    cert,key=lineage(site["domain"])
    need(certificate_pair(cert,key,site["domain"])==site["fingerprint"],"source certificate changed since preview")
    with tarfile.open(fileobj=sys.stdout.buffer,mode="w|gz") as t:
        for name,path,private in (("fullchain.pem",cert,False),("privkey.pem",key,True)):
            data=secure_file(path,private)
            info=tarfile.TarInfo(name)
            info.size=len(data);info.mode=0o600 if private else 0o644
            t.addfile(info,io.BytesIO(data))


def bundle_data(path):
    with tarfile.open(path,mode="r:gz") as t:
        members=t.getmembers()
        need(len(members)==2 and {m.name for m in members}=={"fullchain.pem","privkey.pem"} and
             all(m.isfile() and 0<m.size<=MAX_PEM for m in members),"invalid certificate bundle")
        return {m.name:t.extractfile(m).read() for m in members}


def exclusive(path, data, mode):
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    ino=os.fstat(fd).st_ino
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(data);f.flush();os.fsync(fd)
        return ino,hashlib.sha256(data).hexdigest()
    except BaseException:
        if path.lstat().st_ino==ino and not path.is_symlink():path.unlink()
        raise
    finally:
        os.close(fd)


def verify_bundle(site, bundle):
    data=bundle_data(bundle)
    # Owned private temp in the already-owned target stage; not the Nginx tree.
    with tempfile.TemporaryDirectory(dir=str(Path(bundle).parent)) as tmp:
        tmp=Path(tmp)
        for name,value in data.items():
            exclusive(tmp/name,value,0o600)
        # Temp files have root-only access; ssl chain verification uses trust store.
        need(certificate_pair(tmp/"fullchain.pem",tmp/"privkey.pem",site["domain"])==site["fingerprint"],
             "transferred certificate does not match preview")
    return data


def paths(op):
    operation(op)
    return (Path("/etc/nginx")/("dockshift-"+op),
            Path("/etc/nginx/conf.d")/("dockshift-"+op+".conf"),
            Path("/var/lib")/("dockshift-web-"+op))


def render(site, op, new_lineage=None):
    domain=domain_name(site["domain"]); port=valid_port(site["target_port"])
    base,config,webroot=paths(op)
    if new_lineage is not None:
        need(new_lineage=="dockshift-"+op,"unexpected renewal lineage")
        cert=Path("/etc/letsencrypt/live")/new_lineage
    else:
        cert=base
    need(site["redirect"] in ("301","308") and all(x in HEADERS for x in site["headers"]) and
         len(set(site["headers"]))==len(site["headers"]),"invalid saved routing plan")
    proxy_lines=(["        proxy_http_version 1.1;"] if site["http11"] else []) + [
        f"        proxy_set_header {key} {HEADERS[key]};" for key in site["headers"]]
    return ("# Managed by DockShift operation "+op+"\n"
            "server {\n    listen 80;\n    server_name "+domain+";\n"
            "    location ^~ /.well-known/acme-challenge/ {\n"
            f"        root {webroot};\n        try_files $uri =404;\n    }}\n"
            f"    location / {{ return {site['redirect']} https://$host$request_uri; }}\n}}\n"
            "server {\n    listen 443 ssl;\n    server_name "+domain+";\n"
            f"    ssl_certificate {cert}/fullchain.pem;\n"
            f"    ssl_certificate_key {cert}/privkey.pem;\n"
            "    ssl_protocols TLSv1.2 TLSv1.3;\n"
            "    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n"
            "    ssl_prefer_server_ciphers off;\n"
            f"    location / {{\n        proxy_pass http://127.0.0.1:{port};\n"
            +"\n".join(proxy_lines)+"\n    }\n}\n").encode()


@contextlib.contextmanager
def lock():
    trusted_dir("/etc/nginx")
    fd=os.open("/etc/nginx/.dockshift.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        m=os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and not m.st_mode & 0o077,"untrusted Nginx operation lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def remove_owned(path, receipt):
    m=path.lstat()
    # Install requires root; compare to the actual executor UID for testability.
    need(stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_ino==receipt[0] and
        hashlib.sha256(path.read_bytes()).hexdigest()==receipt[1],"own file changed; manual infrastructure reconciliation required")
    path.unlink()


def install(site, op, bundle):
    # All reservations are exclusive; rollback only these receipts. If killed
    # ungracefully, the own operation path is recorded in the journal and
    # existing artifacts prevent another overwrite.
    base,conf,webroot=paths(op)
    data=verify_bundle(site,bundle)
    created_dirs=[]; created_files=[]
    with lock():
        need(target(site)["target_ip"]==site["target_ip"],"target address changed since preview")
        try:
            for path,mode in ((base,0o700),(webroot,0o755)):
                path.mkdir(mode=mode)
                created_dirs.append((path,path.stat().st_ino))
                os.chmod(path,mode)
            for path in (webroot/".well-known",webroot/".well-known/acme-challenge"):
                path.mkdir(mode=0o755);created_dirs.append((path,path.stat().st_ino));os.chmod(path,0o755)
            for name,value in data.items():
                p=base/name; created_files.append((p,exclusive(p,value,0o600)))
            p=base/"owner"; created_files.append((p,exclusive(p,(op+"\n").encode(),0o600)))
            config=render(site,op)
            created_files.append((conf,exclusive(conf,config,0o644)))
            command("nginx","-t")
            command("nginx","-s","reload")
            target(site,installed=op)
            # Signal can succeed before master has loaded the new server.
            for attempt in range(8):
                try:
                    code=origin(site["domain"],site["target_ip"],site["fingerprint"],site["status"])
                    break
                except Block:
                    if attempt==7:raise
                    time.sleep(1)
            return {"status":code,"config":str(conf),"certificate_dir":str(base),"webroot":str(webroot),"config_sha256":hashlib.sha256(config).hexdigest()}
        except BaseException:
            try:
                # The config is the last file; remove it first, reload previous
                # valid configuration, then remove only our receipt-owned files.
                for path,receipt in reversed(created_files):
                    if path==conf:
                        remove_owned(path,receipt)
                        command("nginx","-t")
                        command("nginx","-s","reload")
                for path,receipt in reversed(created_files):
                    if path!=conf:remove_owned(path,receipt)
                for path,inode in reversed(created_dirs):
                    need(path.lstat().st_ino==inode and not path.is_symlink(),"owned infrastructure directory changed")
                    path.rmdir()
            except Exception:
                raise InstallFailure("site installation failed; scoped rollback incomplete, inspect operation-owned Nginx files manually","incomplete") from None
            raise InstallFailure("site installation failed; own infrastructure changes rolled back; unrelated sites untouched","complete") from None


def assert_installed(site,op,receipt):
    base,conf,webroot=paths(op)
    need(receipt["config"]==str(conf) and receipt["certificate_dir"]==str(base) and
         receipt["webroot"]==str(webroot),"unexpected stored site paths")
    need(secure_file(base/"owner",True)==(op+"\n").encode(),"operation does not own site")
    value=secure_file(conf)
    need(hashlib.sha256(value).hexdigest()==receipt["config_sha256"] and value==render(site,op),
         "managed site was changed; inspect manually")
    need(target(site,installed=op)["target_ip"]==site["target_ip"],"target IPv4 address changed")
    need(certificate_pair(base/"fullchain.pem",base/"privkey.pem",site["domain"],0)==site["fingerprint"],
         "installed temporary certificate changed")
    origin(site["domain"],site["target_ip"],site["fingerprint"],site["status"])
    return base,conf,webroot,value


def existing_account():
    root=trusted_dir("/etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org/directory")
    accounts=[]
    for p in root.iterdir():
        if re.fullmatch(r"[a-f0-9]{32,64}",p.name) and not p.is_symlink() and p.is_dir():
            trusted_dir(p)
            for name in ("regr.json","private_key.json"):
                m=(p/name).lstat()
                need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and not m.st_mode & (0o077 if name=="private_key.json" else 0o022),
                     "untrusted Certbot account metadata")
            accounts.append(p.name)
    need(len(accounts)==1,"one existing production Certbot account required; no account registration")
    return accounts[0]


def renewal_check(site,op,receipt):
    # No scheduler configuration or Certbot registration is changed.
    base,conf,webroot,_=assert_installed(site,op,receipt)
    need(shutil.which("certbot") and shutil.which("systemctl"),"existing Certbot and standard active renewal timer required; use Advanced")
    need(command("systemctl","is-enabled","certbot.timer").strip()==b"enabled" and
         command("systemctl","is-active","certbot.timer").strip()==b"active",
         "Certbot renewal scheduler is not enabled/active; use Advanced")
    # A standard timer may otherwise execute unrelated global hooks for a
    # newly introduced certificate. Refuse custom hooks/service overrides.
    for kind in ("pre","deploy","post"):
        directory=Path("/etc/letsencrypt/renewal-hooks")/kind
        if directory.exists():
            trusted_dir(directory)
            need(not any(directory.iterdir()),"global Certbot hooks require Advanced")
    need(not command("systemctl","show","certbot.service","--property=DropInPaths","--value").strip(),
         "custom Certbot service override requires Advanced")
    service=command("systemctl","show","certbot.service","--property=ExecStart","--value").decode()
    need(re.search(r"argv\[\]=/usr/bin/certbot (?:-q renew|renew -q|renew)(?:\s*;|\s*})",service),
         "nonstandard Certbot renewal service requires Advanced")
    trusted_dir(webroot/".well-known/acme-challenge")
    existing_account()
    name="dockshift-"+op
    # Never reconfigure an existing or partially created certificate lineage.
    for p in (Path("/etc/letsencrypt/live")/name,Path("/etc/letsencrypt/archive")/name,
              Path("/etc/letsencrypt/renewal")/(name+".conf"),base/"renew-nginx"):
        need(not os.path.lexists(p),"renewal lineage/hook already exists; inspect manually, no overwrite")
    return {"site":site["domain"],"lineage":name,"webroot":str(webroot)}


def replace_config(conf, expected, replacement):
    need(secure_file(conf)==expected,"managed nginx config changed before atomic replacement")
    f=tempfile.NamedTemporaryFile(dir=conf.parent,prefix=".dockshift-replace-",delete=False)
    tmp=Path(f.name)
    try:
        os.fchmod(f.fileno(),0o644);f.write(replacement);f.flush();os.fsync(f.fileno());f.close()
        need(secure_file(conf)==expected,"managed nginx config changed during replacement")
        os.replace(tmp,conf)
        fd=os.open(conf.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        f.close()
        if tmp.exists():tmp.unlink()


def verify_renewal_config(site,op,hook,webroot):
    name="dockshift-"+op
    text=secure_file(Path("/etc/letsencrypt/renewal")/(name+".conf")).decode()
    # Read only exact options, never disclose the account or arbitrary settings.
    opts={}
    for line in text.splitlines():
        if line.strip().startswith(("#","[")) or "=" not in line:
            continue
        key,value=line.split("=",1)
        opts[key.strip()]=value.strip().strip("'\"").rstrip(",")
    need(opts.get("authenticator")=="webroot" and
         opts.get("server")=="https://acme-v02.api.letsencrypt.org/directory" and
         opts.get("renew_hook",opts.get("deploy_hook"))==str(hook) and
         (opts.get(site["domain"])==str(webroot) or opts.get("webroot_path")==str(webroot)) and
         not opts.get("pre_hook") and not opts.get("post_hook"),
         "Certbot did not persist the expected scoped renewal settings")


def renew(site,op,receipt):
    # Called only by explicit --yes, after the controller verifies new DNS
    # and externally reachable HTTPS. Requires an existing configured account.
    with lock():
        check=renewal_check(site,op,receipt)
        base,conf,webroot,old=assert_installed(site,op,receipt)
        name=check["lineage"];hook=base/"renew-nginx"
        hook_data=("#!/bin/sh\nset -eu\n"
            f'test "${{RENEWED_LINEAGE:-}}" = "/etc/letsencrypt/live/{name}" || exit 0\n'
            f'test "${{RENEWED_DOMAINS:-}}" = "{site["domain"]}" || exit 1\n'
            "nginx -t >/dev/null 2>&1\nnginx -s reload >/dev/null 2>&1\n").encode()
        exclusive(hook,hook_data,0o700)
        common=("certbot","--config","/dev/null","--non-interactive","--no-directory-hooks")
        # No --agree-tos, no email/account creation, no installer, no global
        # renewal/force, no unrelated directory hooks. If the account needs
        # setup, certbot fails and the temporary certificate remains installed.
        try:
            command(*common,"certonly","--webroot","--webroot-path",str(webroot),
                    "--cert-name",name,"-d",site["domain"],"--server","https://acme-v02.api.letsencrypt.org/directory",
                    "--account",existing_account(),
                    "--deploy-hook",str(hook),timeout=180)
            cert,key=lineage(name)
            fp=certificate_pair(cert,key,site["domain"])
            verify_renewal_config(site,op,hook,webroot)
            # Actual scoped staging ACME check; never renew other lineages.
            command(*common,"renew","--cert-name",name,"--dry-run",timeout=180)
        except Exception:
            # Leave any newly issued dedicated certificate/lineage intact for
            # inspection. Do not remove account data or existing renewal files.
            raise Block("scoped ACME issue/renewal check failed; temporary trusted certificate remains installed; review this lineage in Advanced") from None
        new=render(site,op,new_lineage=name)
        changed=False
        try:
            replace_config(conf,old,new);changed=True
            command("nginx","-t");command("nginx","-s","reload")
            target(site,installed=op)
            for attempt in range(8):
                try:
                    code=origin(site["domain"],site["target_ip"],fp,site["status"])
                    break
                except Block:
                    if attempt==7:raise
                    time.sleep(1)
            return {"status":code,"lineage":name,"fingerprint":fp,"config_sha256":hashlib.sha256(new).hexdigest(),"renewal_tested":True}
        except Exception:
            if changed:
                try:
                    replace_config(conf,new,old);command("nginx","-t");command("nginx","-s","reload")
                except Exception:
                    raise Block("renewal configuration rollback incomplete; inspect only this managed site") from None
            raise Block("new certificate installation failed; temporary site configuration retained") from None


def main():
    mode=sys.argv[1]
    if mode=="source":
        print(json.dumps(source(json.loads(sys.argv[2]))))
    elif mode=="target":
        print(json.dumps(target(json.loads(sys.argv[2]))))
    elif mode=="export":
        emit_bundle(json.loads(sys.argv[2]))
    elif mode=="bundle":
        verify_bundle(json.loads(sys.argv[2]),sys.argv[3])
    elif mode=="renew-check":
        print(json.dumps(renewal_check(json.loads(sys.argv[2]),sys.argv[3],json.loads(sys.argv[4]))))
    elif mode=="renew":
        print(json.dumps(renew(json.loads(sys.argv[2]),sys.argv[3],json.loads(sys.argv[4]))))
    elif mode=="install":
        # Convert graceful kill into exception so scoped rollback can run.
        def cancelled(signum,frame):
            raise Block("site operation cancelled")
        signal.signal(signal.SIGTERM,cancelled);signal.signal(signal.SIGINT,cancelled)
        try:
            print(json.dumps(install(json.loads(sys.argv[2]),sys.argv[3],sys.argv[4])))
        except InstallFailure as e:
            print(json.dumps({"installation_failed":True,"rollback":e.rollback}))
        except Block:
            print(json.dumps({"installation_failed":True,"rollback":"not_started"}))
    else:
        raise Block("unsupported site operation")


if __name__=="__main__":
    try:
        main()
    except Block as e:
        # Safe fixed reasons only. Do not output exception stack or raw config.
        print(str(e),file=sys.stderr)
        sys.exit(1)
    except Exception:
        sys.exit(1)
