"""Fail closed for visible connected direct clients; no names or data output."""
import json,re,subprocess,sys
def main():
    wanted=json.loads(sys.argv[1])
    for proto,flag in (("tcp","-tnp"),("udp","-uanp")):
        data=subprocess.check_output(["ss","-H",flag],stderr=subprocess.DEVNULL,text=True,timeout=15)
        for line in data.splitlines():
            fields=line.split()
            if len(fields)<5:raise ValueError("socket inventory")
            offset=1 if fields[0] in ("tcp","udp") else 0
            if len(fields)<5+offset:raise ValueError("socket inventory")
            if fields[offset] not in ("ESTAB","ESTABLISHED","CONNECTED"):continue
            peer=fields[4+offset]
            ip,_,port=peer.rpartition(":")
            if not port.isdecimal():continue
            ip=ip.strip("[]")
            for p,n,h,web in wanted:
                if p!=proto or n!=int(port) or ip!=h:continue
                processes=re.findall(r'\("([^"]+)",',line)
                if not web or not processes or any(x!="nginx" for x in processes):
                    raise ValueError("direct consumer")
try:main()
except Exception:sys.exit(1)
