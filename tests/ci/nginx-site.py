"""Offline adapter cases. No production Nginx, DNS, certbot or SSH."""
import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("adapter",ROOT/"src/engine/nginx_site.py")
web=importlib.util.module_from_spec(spec);spec.loader.exec_module(web)
DOMAIN="site.fixture.test"
OP="abcdef0123456789abcdef01"
SITE=f"""server {{
 listen 443 ssl;
 server_name {DOMAIN};
 ssl_certificate /etc/letsencrypt/live/{DOMAIN}/fullchain.pem;
 ssl_certificate_key /etc/letsencrypt/live/{DOMAIN}/privkey.pem;
 location / {{
    proxy_pass http://127.0.0.1:18089;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
 }}
}}
server {{ listen 80; server_name {DOMAIN}; return 301 https://$host$request_uri; }}
server {{ listen 80; server_name unrelated.fixture.test; location / {{ proxy_pass http://127.0.0.1:19999; }} }}
"""
class TestAdapter(unittest.TestCase):
    def plan(self):
        shape=web.source_shape(web.parse(SITE),[18089])
        return dict(shape,target_port=20000,target_ip="192.0.2.2",fingerprint="a"*64,status=200)
    def test_exact_site_and_scope(self):
        plan=self.plan()
        self.assertEqual(plan["domain"],DOMAIN)
        self.assertEqual(plan["headers"],["Host","X-Forwarded-Proto"])
        txt=web.render(plan,OP).decode()
        self.assertIn("proxy_pass http://127.0.0.1:20000;",txt)
        self.assertIn("location ^~ /.well-known/acme-challenge/",txt)
        self.assertNotIn("unrelated.fixture.test",txt)
        self.assertNotIn("18089",txt)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3",txt)
        self.assertIn("/etc/letsencrypt/live/dockshift-"+OP+"/fullchain.pem",web.render(plan,OP,"dockshift-"+OP).decode())
        self.assertIsNone(web.source_shape(web.parse(SITE),[11111]))
    def test_fail_closed_cases(self):
        variants=[
            SITE+'stream { server { listen 9443; proxy_pass 127.0.0.1:9999; }}',
            'auth_basic "private"; '+SITE,
            'http { auth_basic "private"; '+SITE+' }',
            SITE.replace("listen 443 ssl;","listen 443 ssl proxy_protocol;"),
            SITE.replace("server_name "+DOMAIN,"server_name "+DOMAIN+" unrelated.fixture.test"),
            SITE.replace("proxy_pass http://127.0.0.1:18089;","proxy_pass http://127.0.0.1:18089; proxy_set_header Authorization secret-fixture-marker;"),
            SITE.replace("location / {","location /api {",1),
            SITE.replace("return 301 https://$host$request_uri;","return 200 arbitrary;"),
            "upstream named { server 127.0.0.1:18089; } server { location / {proxy_pass http://named;} }",
            SITE.replace("proxy_pass http://127.0.0.1:18089","proxy_pass http://localhost:18089"),
        ]
        for config in variants:
            with self.subTest(case=variants.index(config)),self.assertRaises(web.Block):
                web.source_shape(web.parse(config),[18089])
        with self.assertRaises(web.Block):
            web.render(dict(self.plan(),domain="bad;server{}"),OP)
    def test_certbot_redirect_shape(self):
        sample=SITE.replace("return 301 https://$host$request_uri; }","if ($host = "+DOMAIN+") { return 301 https://$host$request_uri; } return 404; }",1)
        self.assertEqual(web.source_shape(web.parse(sample),[18089])["redirect"],"301")
    def test_certificates_real_openssl(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            def run(*args):
                subprocess.run(args,cwd=d,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","40","-subj","/CN=fixture-only-ca","-keyout","ca.key","-out","ca.pem")
            run("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+DOMAIN,"-keyout","site.key","-out","site.csr")
            ext=d/"ext";ext.write_text("subjectAltName=DNS:"+DOMAIN+"\\n")
            run("openssl","x509","-req","-in","site.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","30","-extfile","ext","-out","leaf.pem")
            (d/"fullchain.pem").write_bytes((d/"leaf.pem").read_bytes()+(d/"ca.pem").read_bytes())
            with patch.dict(os.environ,{"SSL_CERT_FILE":str(d/"ca.pem")}):
                self.assertEqual(len(web.certificate_pair(d/"fullchain.pem",d/"site.key",DOMAIN)),64)
                with self.assertRaises(web.Block):web.certificate_pair(d/"fullchain.pem",d/"ca.key",DOMAIN)
                with self.assertRaises(web.Block):web.certificate_pair(d/"fullchain.pem",d/"site.key","other.fixture.test")
                ext.write_text("subjectAltName=DNS:"+DOMAIN+",DNS:unrelated.fixture.test\\n")
                run("openssl","x509","-req","-in","site.csr","-CA","ca.pem","-CAkey","ca.key","-CAserial","ca.srl","-days","30","-extfile","ext","-out","multi.pem")
                with self.assertRaises(web.Block):web.certificate_pair(d/"multi.pem",d/"site.key",DOMAIN)
                ext.write_text("subjectAltName=DNS:"+DOMAIN+"\\n")
                run("openssl","x509","-req","-in","site.csr","-CA","ca.pem","-CAkey","ca.key","-CAserial","ca.srl","-days","1","-extfile","ext","-out","soon.pem")
                with self.assertRaises(web.Block):web.certificate_pair(d/"soon.pem",d/"site.key",DOMAIN)
    def test_bundle_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"bundle.tgz"
            with tarfile.open(path,"w:gz") as a:
                for name in ("../fullchain.pem","privkey.pem"):
                    i=tarfile.TarInfo(name);i.size=3;a.addfile(i,io.BytesIO(b"abc"))
            with self.assertRaises(web.Block):web.bundle_data(path)
    def test_rollback_own_only_after_failed_reload(self):
        site=self.plan()
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);base=d/"site";conf=d/"ours.conf";root=d/"webroot"
            other=d/"unrelated.conf";other.write_bytes(b"keep unchanged")
            def cmd(*args,**kwargs):
                if args==("nginx","-s","reload") and conf.exists():
                    raise web.Block("fixture reload failed")
                return b""
            with patch.object(web,"paths",return_value=(base,conf,root)),patch.object(web,"verify_bundle",return_value={"fullchain.pem":b"synthetic-cert","privkey.pem":b"synthetic-key"}),patch.object(web,"lock",contextlib.nullcontext),patch.object(web,"target",return_value={"target_ip":site["target_ip"]}),patch.object(web,"command",side_effect=cmd):
                with self.assertRaisesRegex(web.Block,"rolled back"):
                    web.install(site,OP,"synthetic-only")
            self.assertFalse(base.exists());self.assertFalse(conf.exists());self.assertFalse(root.exists())
            self.assertEqual(other.read_bytes(),b"keep unchanged")
    def test_scoped_acme_commands_and_config_replacement(self):
        # This is an offline command boundary test, NOT actual ACME issuance.
        site=self.plan()
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);base=d/"site";base.mkdir();conf=d/"ours.conf";root=d/"webroot";root.mkdir()
            other=d/"unrelated.conf";other.write_bytes(b"keep unchanged")
            old=b"own temporary TLS config";conf.write_bytes(old)
            calls=[]
            def run(*args,**kwargs):calls.append(args);return b""
            with patch.object(web,"paths",return_value=(base,conf,root)),patch.object(web,"lock",contextlib.nullcontext),patch.object(web,"renewal_check",return_value={"lineage":"dockshift-"+OP}),patch.object(web,"assert_installed",return_value=(base,conf,root,old)),patch.object(web,"existing_account",return_value="fixture-account-only"),patch.object(web,"lineage",return_value=(base/"new.pem",base/"new.key")),patch.object(web,"certificate_pair",return_value="b"*64),patch.object(web,"verify_renewal_config"),patch.object(web,"target",return_value={"target_ip":site["target_ip"]}),patch.object(web,"origin",return_value=200),patch.object(web,"command",side_effect=run),patch.object(web,"secure_file",side_effect=lambda p,*args:Path(p).read_bytes()):
                result=web.renew(site,OP,{"fixture":True})
            acme=[c for c in calls if c[0]=="certbot"]
            self.assertEqual(len(acme),2)
            for args in acme:
                self.assertEqual(args[args.index("--cert-name")+1],"dockshift-"+OP)
                self.assertIn("--no-directory-hooks",args)
                self.assertNotIn("--agree-tos",args);self.assertNotIn("--force-renewal",args);self.assertNotIn("--nginx",args)
            self.assertIn("certonly",acme[0]);self.assertIn("--webroot",acme[0]);self.assertIn("renew",acme[1]);self.assertIn("--dry-run",acme[1])
            self.assertIn("/etc/letsencrypt/live/dockshift-"+OP+"/fullchain.pem",conf.read_text())
            self.assertIn("/etc/letsencrypt/live/dockshift-"+OP,(base/"renew-nginx").read_text())
            self.assertEqual(other.read_bytes(),b"keep unchanged")
            self.assertTrue(result["renewal_tested"])
if __name__=="__main__":unittest.main()
