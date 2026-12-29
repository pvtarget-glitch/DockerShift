"""Operate the real dockshift default entry point in a private pseudoterminal."""
import codecs
import json
import html
import pathlib
import unicodedata
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import tempfile

hosts_only = "--hosts-only" in sys.argv[2:]
guide_only = "--guide-only" in sys.argv[2:]
rows, columns = (25, 48) if "--narrow" in sys.argv[2:] else (50, 150)
env = {**os.environ, "TERM": "xterm-256color"}
test_home = None
if hosts_only or guide_only:
    test_home = tempfile.TemporaryDirectory()
    home = pathlib.Path(test_home.name)
    (home / ".ssh").mkdir()
    (home / ".ssh/config").write_text("Host lab-alpha lab-beta lab-gamma\n HostName example.invalid\n")
    # No operation in the local picker regression is allowed to contact SSH.
    (home / "ssh").write_text('#!/bin/sh\ntouch "$HOME/unexpected-ssh"\nexit 88\n')
    (home / "ssh").chmod(0o700)
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_STATE_HOME=str(home / ".local/state"), PATH=str(home)+os.pathsep+env["PATH"])
if guide_only:
    # Private synthetic preflight-only record. No remote stages or application
    # acceptance exist in this fixture; the real migration is tested separately.
    ident = "1234567890abcdef12345678"
    jobs = home / ".local/state/dockshift/jobs"
    jobs.mkdir(mode=0o700, parents=True)
    plan = dict(project=dict(name="lab", root="/srv/lab", files=["compose.yaml"], status="running"),
                source="lab-alpha", target="lab-beta", destination="/srv/moved",
                model=dict(services=[dict(name="app",image="test:1",db=None,mounts=[])],
                           volumes=[],db_binds=[],ports=[],warnings=[],networks=[]),
                options=dict(bandwidth_mib=10,copy_files=True,databases=True,volumes=True,proxy=False,
                             restart_source=False,mode="Cold",transfer="Relay"),containers={},sqlite=[],proxies=[],
                size_kib=1,free_kib=100,source_engine="a",target_engine="b",notes=[],blockers=[])
    journal = dict(schema=1,id=ident,plan=plan,phase="preparing",
                   source_stage="/srv/.dockshift-job-"+ident,target_stage="/srv/.dockshift-job-"+ident,
                   touched=False,claimed=False,created=False,frozen_state="",snapshots=[],transferred=[],
                   events=[],summary=None,guide=dict(schema=1,no_web=True,sites=[],confirmations=[],
                                                    apply_started=False,target_start_attempted=False))
    (jobs/(ident+".json")).write_text(json.dumps(journal))
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
child = subprocess.Popen([sys.argv[1]], stdin=slave, stdout=slave, stderr=slave,
                         start_new_session=True, env=env)
os.close(slave)
# Ratatui transmits cursor-positioned diffs. Stripping ANSI loses both
# whitespace and unchanged letters; reconstruct the terminal screen instead.
grid = [[" "] * columns for _ in range(rows)]
decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
carry = ""
row = col = 0
csi = re.compile(r"\x1b\[([0-?]*)([ -/]*)([@-~])")

def feed(raw):
    global carry, row, col, grid
    carry += decoder.decode(raw)
    i = 0
    while i < len(carry):
        char = carry[i]
        if char == "\x1b":
            if i + 1 == len(carry):
                break
            if carry[i+1] == "[":
                m = csi.match(carry, i)
                if not m:
                    break
                args, _, op = m.groups()
                vals = [int(x) if x.isdigit() else 0 for x in args.split(";")]
                n = vals[0] or 1
                if op in ("H", "f"):
                    row, col = n - 1, (vals[1] or 1) - 1 if len(vals) > 1 else 0
                elif op == "G": col = n - 1
                elif op == "d": row = n - 1
                elif op == "A": row -= n
                elif op == "B": row += n
                elif op == "C": col += n
                elif op == "D": col -= n
                elif op == "J" and vals[0] in (2, 3): grid = [[" "] * columns for _ in range(rows)]
                elif op == "K" and 0 <= row < rows: grid[row][max(0,col):] = [" "] * max(0, columns-max(0,col))
                row = max(0, min(rows-1, row)); col = max(0, min(columns-1, col))
                i = m.end()
                continue
            i += 2
            continue
        if char == "\r": col = 0
        elif char == "\n": row = min(row + 1, rows - 1)
        elif char >= " " and not unicodedata.combining(char):
            if 0 <= row < rows and 0 <= col < columns: grid[row][col] = char
            col += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        i += 1
    carry = carry[i:]

def await_display(predicate, description, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        display = "\n".join("".join(line) for line in grid)
        if predicate(display): return
        if child.poll() is not None: break
        if select.select([master], [], [], 0.3)[0]:
            try:
                feed(os.read(master, 65536))
            except OSError as e:
                if e.errno != 5:
                    raise
                child.wait(timeout=10)
                break
    summary = ["".join(line).strip() for line in grid]
    detail = "\n".join(line for line in summary if line.strip(" ─│╭─╮╯╰┌┐└┘"))[-2200:]
    fixture = pathlib.Path(os.environ["HOME"]).parent / "redis.secret"
    if fixture.is_file() and not (hosts_only or guide_only):
        detail = detail.replace(fixture.read_text().split(" ")[0], "[redacted]")
    raise RuntimeError(f"TUI did not show {description!r} (exit={child.poll()}): " + detail)

def wait_screen(phrase, timeout=90):
    await_display(lambda display: phrase in display, phrase, timeout)

def picker_test():
    down, up, tab = b"\x1b[B", b"\x1b[A", b"\t"
    # Slice the two actual widget rectangles; matching the entire terminal
    # would let both list cursors move together without failing this test.
    def check(focus, cursor, chosen):
        def match(display):
            lines = display.splitlines()
            if columns < 66:
                split = next((i for i, line in enumerate(lines) if "┌Target" in line), 0)
                panels = ["\n".join(lines[3:split]), "\n".join(lines[split:rows-6])]
            else:
                panels = ["\n".join(line[:columns//2] for line in lines[3:rows-5]),
                          "\n".join(line[columns//2:] for line in lines[3:rows-5])]
            for i, panel in enumerate(panels):
                selected = chosen[i] or "(none)"
                if f"Selected: {selected}" not in panel: return False
                if ("[active]" in panel) != (i == focus): return False
                if i == focus:
                    if not re.search(r"› [✓ ] " + re.escape(cursor) + r"(?=[ │])", panel): return False
                    if panel.count("›") != 1: return False
                elif "›" in panel: return False
                if chosen[i] and chosen[i] in ("lab-alpha", "lab-beta", "lab-gamma"):
                    if not re.search(r"✓ " + re.escape(chosen[i]) + r"(?=[ │])", panel): return False
            return True
        await_display(match, f"picker focus={focus} cursor={cursor} chosen={chosen}", 5)

    check(0, "lab-alpha", [None, None])
    keys(b"\r");wait_screen("Choose Source with Space first", 5)
    keys(down);check(0, "lab-beta", [None, None])
    keys(b" ");check(0, "lab-beta", ["lab-beta", None]);wait_screen("Source selected", 5)
    keys(b"\r");wait_screen("Choose Target with Space first", 5)
    keys(tab);check(1, "lab-alpha", ["lab-beta", None])
    keys(down);keys(b" ");keys(b"\r");wait_screen("Source and Target must be different", 5)
    keys(down);check(1, "lab-gamma", ["lab-beta", "lab-beta"])
    keys(b" ");check(1, "lab-gamma", ["lab-beta", "lab-gamma"]);wait_screen("Both selected", 5)
    keys(tab);check(0, "lab-beta", ["lab-beta", "lab-gamma"])
    keys(up);check(0, "lab-alpha", ["lab-beta", "lab-gamma"])
    keys(tab);check(1, "lab-gamma", ["lab-beta", "lab-gamma"])
    keys(b"e");wait_screen("Edit: lab-gamma", 5);keys(b"\x7f");keys(b"\x1b")
    check(1, "lab-gamma", ["lab-beta", "lab-gamma"])
    keys(b"p");wait_screen("New profile name", 5);keys(b"saved\r");wait_screen("Profile saved saved locally", 5)
    keys(down);keys(b" ");wait_screen("Selected: profile:saved", 5)
    keys(tab);check(0, "lab-alpha", ["lab-beta", "profile:saved"])
    keys(down);keys(down);keys(b" ");keys(b"\r");wait_screen("Source and Target must be different", 5)
    keys(tab);keys(b"D");wait_screen("Press D again", 5);keys(b"D");wait_screen("removed locally", 5)
    check(1, "lab-gamma", ["lab-gamma", None])
    assert not (home / "unexpected-ssh").exists(), "Host picker unexpectedly invoked SSH"
    # Now intentionally attempt inventory with a stub, not a network connection.
    (home / "ssh").write_text('#!/bin/sh\necho RAW_SSH_SENTINEL >&2\nexit 255\n')
    keys(up);keys(b" ");keys(b"\r")
    wait_screen("SSH exit 255", 5)
    joined = " ".join(" ".join("".join(line).split()) for line in grid)
    assert "docker compose ls" in joined and "lab-gamma" in joined and "RAW_SSH_SENTINEL" not in joined
    result = subprocess.run([sys.argv[1], "inspect", "--host", "lab-gamma"], env=env, capture_output=True, timeout=10)
    assert result.returncode and b"SSH exit 255" in result.stderr and b"'lab-gamma' 'docker compose ls'" in result.stderr
    assert b"RAW_SSH_SENTINEL" not in result.stderr
    (home / "ssh").write_text('#!/bin/sh\necho RAW_SSH_SENTINEL >&2\nexit 127\n')
    result = subprocess.run([sys.argv[1], "inspect", "--host", "lab-beta"], env=env, capture_output=True, timeout=10)
    assert result.returncode and b"lab-beta" in result.stderr and b"Docker Engine, Compose v2" in result.stderr
    assert b"RAW_SSH_SENTINEL" not in result.stderr

def screenshot(name):
    """Render the actually captured terminal cells as a small, lossless SVG."""
    output=os.environ.get("DOCKSHIFT_CI_SCREENSHOTS")
    if not output:return
    directory=pathlib.Path(output);directory.mkdir(parents=True,exist_ok=True)
    elements=['<svg xmlns="http://www.w3.org/2000/svg" width="1380" height="960" viewBox="0 0 1380 960">','<title>'+html.escape("DockShift real terminal: "+name)+'</title>','<rect width="1380" height="960" rx="14" fill="#111825"/>','<g font-family="DejaVu Sans Mono,monospace" font-size="14" xml:space="preserve">']
    for i,line in enumerate(grid):
        content="".join(line).rstrip()
        if content:
            color="#68e8de" if i<3 else "#d7e3ed"
            elements.append(f'<text x="20" y="{24+i*18}" fill="{color}">{html.escape(content)}</text>')
    elements.extend(['</g>','</svg>'])
    (directory/f"{name}.svg").write_text("\n".join(elements)+"\n")
def keys(data):
    os.write(master, data)
    time.sleep(0.13)

try:
    wait_screen("Space choose")
    if guide_only:
        keys(b"r");wait_screen("Saved cutovers");keys(b"\r");wait_screen("NEXT: backup")
        keys(b"M");wait_screen("Complete preparation")
        keys(b"C");wait_screen("NEXT: dependencies")
        keys(b"\x1b");wait_screen("1 Hosts");keys(b"r");wait_screen("Saved cutovers");keys(b"\r")
        wait_screen("NEXT: dependencies");keys(b"C");wait_screen("NEXT: fence")
        assert not (home / "unexpected-ssh").exists()
        keys(b"q");assert child.wait(timeout=10)==0
        record=json.loads((jobs/(ident+".json")).read_text())
        assert [x["step"] for x in record["guide"]["confirmations"]]==["backup","dependencies"]
        print(f"PASS saved guide, manual gates, resume and no SSH ({columns}×{rows})")
        sys.exit(0)
    if hosts_only:
        picker_test()
        keys(b"q");assert child.wait(timeout=10) == 0
        print(f"PASS independent two-panel host picker ({columns}×{rows}); no network; SSH 255 advice verified")
        sys.exit(0)
    if "--express" in sys.argv or "--express-fail" in sys.argv or "--express-kill" in sys.argv or "--express-block" in sys.argv:
        start=time.monotonic()
        keys(b" ");keys(b"\t");keys(b"\x1b[B");keys(b" ");keys(b"\r")
        wait_screen("Select the project");keys(b"\r");wait_screen("3 Express")
        if "--express-block" in sys.argv:
            wait_screen("BLOCK:",60);keys(b"M");wait_screen("BLOCK:",5);keys(b"q")
            assert child.wait(timeout=10)==0;sys.exit(0)
        wait_screen("Ready for Express",90)
        if os.environ.get("DOCKSHIFT_CI_WEB")=="1":
            wait_screen("REMAP app 127.0.0.1:18089",10)
            wait_screen("WEB site.fixture.test",10)
        screenshot("06-express")
        if "--express" in sys.argv:
            # Even Enter/lowercase m on a ready plan must not authorize work.
            keys(b"\rm");wait_screen("Ready for Express")
            assert not list((pathlib.Path(env["XDG_STATE_HOME"])/"dockshift/backups").glob("*/manifest.json"))
        if os.environ.get("DOCKSHIFT_CI_DROP_APPLY_PREFLIGHT") == "1":
            # The next target Docker preflight is the recheck after explicit M.
            (pathlib.Path(env["HOME"]) / "drop-preflight").touch()
        keys(b"M")
        if "--express-kill" in sys.argv:
            wait_screen("Save independent local backup",200)
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=10);sys.exit(0)
        if "--express-fail" in sys.argv:
            wait_screen("rollback completed",240);keys(b"q");assert child.wait(timeout=10)==0;sys.exit(0)
        wait_screen("Project transferred to",350);wait_screen("Local backup:");screenshot("07-express-result")
        keys(b"q");assert child.wait(timeout=10)==0
        print(f"PASS real PTY Express: 7 normal keys (Space, Tab, Down, Space, Enter, Enter, M), one write confirmation; {time.monotonic()-start:.1f}s incl. test probes.")
        sys.exit(0)
    keys(b"p");wait_screen("New profile name");keys(b"ui-source\r");wait_screen("Profile ui-source saved locally")
    for _ in range(4):keys(b"\x1b[B")
    keys(b"D");wait_screen("Press D again");keys(b"D");wait_screen("removed locally")
    for _ in range(3):keys(b"\x1b[A")

    keys(b"\x1b[B");keys(b"\x1b[B");keys(b" ");wait_screen("Selected: profile:fixture-source");keys(b"\t");
    for _ in range(3):keys(b"\x1b[B")
    keys(b" ");wait_screen("Selected: profile:fixture-target");screenshot("01-hosts");keys(b"\r")
    wait_screen("Select the project"); screenshot("02-projects")
    keys(b"\r");wait_screen("3 Express");keys(b"a"); wait_screen("read-only preflight")
    keys(b"e"); wait_screen("Enter save")
    keys(b"\x7f" * len("/srv/demo") + b"/srv/moved\r")
    keys(b"+");wait_screen("Bandwidth estimate: 15 MiB/s");keys(b"\r"); wait_screen("Review plan"); screenshot("03-plan")
    keys(b"M");wait_screen("Choose infrastructure routing")
    keys(b"n");wait_screen("CUTOVER WIZARD");wait_screen("NEXT: backup")
    keys(b"M");wait_screen("Complete preparation checkpoints")
    keys(b"C");wait_screen("NEXT: dependencies");keys(b"C");wait_screen("NEXT: fence")
    keys(b"\x1b");wait_screen("1 Hosts");keys(b"r");wait_screen("Saved cutovers");keys(b"\r")
    wait_screen("NEXT: fence");keys(b"C");wait_screen("NEXT: application")
    keys(b"M");wait_screen("Live migration");wait_screen("Restore / Up",300);screenshot("04-progress")
    wait_screen("Migration report", 300);wait_screen("NEXT: application")
    keys(b"C");wait_screen("NEXT: final");keys(b"C");wait_screen("CUTOVER CHECKLIST COMPLETE");screenshot("05-summary")
    keys(b"q")
    if child.wait(timeout=15) != 0:
        raise RuntimeError("TUI exited with an error")
    print("PASS real guided TUI: independent hosts -> project -> dry-run -> resume -> apply -> application/final acceptance")
finally:
    if child.poll() is None:
        os.killpg(child.pid, signal.SIGTERM)
        child.wait(timeout=15)
    os.close(master)
    if test_home is not None: test_home.cleanup()
