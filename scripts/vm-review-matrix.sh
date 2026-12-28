#!/usr/bin/env bash
# sudo bash scripts/vm-review-matrix.sh --disposable-vm /opt/qual/sysdhardener
# Check the binary's advisory inventory and version gates, then exercise
# independently authored units on Ubuntu x86_64. No configuration is generated
# by sysdhardener for these review settings.
# PASS = observed contrast; UNAVAILABLE = missing prerequisite/evidence;
# FAIL = broken probe or unexpected behavior. Only FAIL makes the matrix fail.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
if [[ $# != 2 || ${1:-} != --disposable-vm || $EUID != 0 ||
      $(uname -m) != x86_64 || $(cat /proc/1/comm) != systemd ]] ||
   systemd-detect-virt --container --quiet || ! systemd-detect-virt --vm --quiet; then
  echo "Usage: sudo bash $0 --disposable-vm /opt/qual/sysdhardener (disposable x86_64 systemd VM only)" >&2
  exit 2
fi
binary=$(realpath -- "$2")
if [[ ! -f $binary || ! -x $binary ]]; then
  echo "Expected an executable binary, e.g. /opt/qual/sysdhardener (/run may be noexec)" >&2
  exit 2
fi
for tool in systemctl journalctl python3 mount umount mountpoint ldd; do
  command -v "$tool" >/dev/null
done
umask 022
work=$(mktemp -d /var/lib/sysd-review-XXXXXXXXXX)
tag=${work##*/}
units=/run/systemd/system
owned=("$work")
prepared=false
cleanup() {
  local status=$?
  trap - EXIT
  trap '' HUP INT TERM
  shopt -s nullglob
  local files=("$units/$tag"-*.service)
  if $prepared && ((${#files[@]})); then
    systemctl stop "${files[@]##*/}" || status=1
    systemctl reset-failed "${files[@]##*/}" 2>/dev/null || :
    rm -f -- "${files[@]}" || status=1
    systemctl daemon-reload || status=1
  fi
  if mountpoint -q "$work/mnt"; then
    umount "$work/mnt" || status=1
  fi
  rm -rf --one-file-system -- "${owned[@]}" || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
if compgen -G "$units/$tag-*.service" >/dev/null; then
  exit 2
fi
for path in /{run,var/lib,var/cache,var/log}/"$tag"-{default,private}; do
  [[ ! -e $path && ! -L $path ]] || exit 2
  owned+=("$path")
done
for path in /{tmp,var/tmp}/"$tag"; do
  mkdir "$path"
  owned+=("$path")
done
prepared=true
chmod 0755 "$work"
mkdir "$work"/{mnt,bin,secret}
cp /usr/bin/true "$work/bin/plain"
cp /usr/bin/true "$work/bin/exception"
echo visible > "$work/secret/token"

cat > "$work/probe.py" <<'PY'
import ctypes, errno, json, os, socket, stat, subprocess, sys
from pathlib import Path

work = Path(__file__).parent
tag = work.name
case, *args = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)

def ns(kind):
    return os.readlink('/proc/self/ns/' + kind)

def attempt(fn):
    try:
        fn()
        return 'ok'
    except OSError as e:
        return errno.errorcode[e.errno]

def bind(port):
    with socket.socket() as s:
        s.bind(('127.0.0.1', int(port)))

def send():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(args[1].encode(), ('127.0.0.1', int(args[0])))

def directory(path):
    p = Path(path)
    if not p.exists():
        return None
    st = p.stat()
    return [st.st_uid, st.st_gid, oct(stat.S_IMODE(st.st_mode)),
            attempt(lambda: (p/'written').write_text(tag))]

if case == 'paths':
    result = [attempt(lambda: subprocess.run([p], check=True))
              for p in (work/'bin/plain', work/'bin/exception')]
    result.append(attempt((work/'secret/token').read_text))
elif case == 'bind':
    result = [attempt(lambda: bind(port)) for port in args]
elif case == 'udp':
    result = attempt(send)
elif case == 'families':
    result = [attempt(lambda: socket.socket(f, socket.SOCK_DGRAM).close())
              for f in (socket.AF_INET, socket.AF_UNIX)]
elif case == 'audit':
    # x86_64 getpgid(0) = syscall 121. Correlate with a unique, short comm.
    if libc.prctl(15, args[0].encode(), 0, 0, 0):
        raise OSError(ctypes.get_errno(), 'PR_SET_NAME')
    result = [os.getpid(), os.getpgid(0) == os.getpgrp()]
elif case == 'proc':
    result = [attempt(Path(f'/proc/{pid}/status').read_text) for pid in ('1', 'self')]
elif case == 'dirs':
    result = [directory(p) for p in args]
elif case == 'mount':
    subprocess.run(['/usr/bin/mount', '-n', '-t', 'tmpfs', '-o', 'size=1M',
                    'tmpfs', work/'mnt'], check=True)
    result = [ns('mnt'), os.path.ismount(work/'mnt')]
elif case == 'cgroup':
    root = Path('/sys/fs/cgroup')
    current = Path('/proc/self/cgroup').read_text().strip().split('::')[-1]
    child = root/current.lstrip('/')/'probe'
    def create():
        child.mkdir()
        child.rmdir()
    result = [ns('cgroup'), current, attempt(create)]
elif case == 'identity':
    result = [ns('user')]
    for kind in ('uid', 'gid'):
        rows = Path('/proc/self/' + kind + '_map').read_text().splitlines()
        result.append([list(map(int, row.split())) for row in rows])
elif case == 'uts':
    original = socket.gethostname()
    # Never attempt a hostname change in the initial UTS namespace.
    if ns('uts') != args[0]:
        socket.sethostname(tag)
    result = [ns('uts'), original, socket.gethostname()]
elif case == 'pid':
    result = [ns('pid'), os.readlink('/proc/1/ns/pid'),
              Path('/proc/' + args[0]).exists()]
elif case == 'tmp':
    result = []
    for p in ('/tmp', '/var/tmp'):
        fs = libc.statfs
        buf = ctypes.create_string_buffer(256)
        if fs(p.encode(), buf):
            raise OSError(ctypes.get_errno(), p)
        result.append([(Path(p)/tag).exists(), os.stat(p).st_dev,
                       ctypes.c_long.from_buffer(buf).value == 0x01021994])
elif case == 'nnp':
    # Query the kernel after exec into the service.
    result = libc.prctl(39, 0, 0, 0, 0)
else:
    raise ValueError(case)
print(json.dumps(result))
PY

python3 -I - "$work" "$units" "$binary" <<'PY'
import json, os, re, shutil, socket, subprocess, sys, time
from pathlib import Path

work, units, binary = map(Path, sys.argv[1:])
tag = work.name
build = subprocess.check_output(['systemctl', '--version'], text=True).split()
version = int(build[1])
print(f'{tag}: systemd {version}', flush=True)
results = {}
names = {}

def unit(key, probe, *properties, args=(), command=None):
    name = f'{tag}-{key}.service'
    names[key] = name
    command = command or ' '.join(['/usr/bin/python3', '-I', str(work/'probe.py'),
                                   probe, *map(str, args)])
    with (units/name).open('x') as out:
        print('[Service]', 'Type=oneshot', 'TimeoutStartSec=15s',
              f'StandardOutput=file:{work}/{key}.json', 'StandardError=journal',
              *properties, f'ExecStart={command}', sep='\n', file=out)

def pair(probe, *properties, common=(), args=()):
    unit(probe+'0', probe, *common, args=args)
    unit(probe+'1', probe, *common, *properties, args=args)

deny = f'NoExecPaths={work}/bin'
pair('paths', deny, f'InaccessiblePaths={work}/secret')
unit('exception', 'paths', deny, f'ExecPaths={work}/bin/exception')
with socket.socket() as a, socket.socket() as b:
    for s in (a, b):
        s.bind(('127.0.0.1', 0))
    ports = [s.getsockname()[1] for s in (a, b)]
pair('bind', 'SocketBindDeny=any', args=ports)
unit('allow', 'bind', 'SocketBindDeny=any', f'SocketBindAllow=ipv4:tcp:{ports[0]}', args=ports)
receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver.bind(('127.0.0.1', 0))
receiver.settimeout(1)
for key, props in [('udp0', []), ('udp1', ['RestrictNetworkInterfaces=~lo']),
                   ('udp2', ['RestrictNetworkInterfaces=lo'])]:
    unit(key, 'udp', *props, args=(receiver.getsockname()[1], tag+key))
pair('families', 'RestrictAddressFamilies=~AF_INET')
pair('proc', 'ProtectProc=noaccess', common=('User=nobody',))
pair('mount', 'PrivateMounts=yes')
pair('identity', 'PrivateUsers=identity')
pair('uts', 'ProtectHostname=private', args=(os.readlink('/proc/1/ns/uts'),))
pair('pid', 'PrivatePIDs=yes', args=(os.getpid(),))
pair('tmp', 'PrivateTmp=disconnected')
pair('nnp', 'NoNewPrivileges=yes')
for mode in ('no', 'private', 'strict'):
    unit(mode, 'cgroup', 'Delegate=yes', 'ProtectControlGroups='+mode)
for i in ('0', '1'):
    unit('audit'+i, 'audit', *(['SystemCallLog=getpgid'] if i == '1' else []),
         args=(tag[-10:]+i,))

dirs = dict(State='/var/lib', Cache='/var/cache', Runtime='/run', Logs='/var/log')
for suffix in ('default', 'private'):
    leaf = tag+'-'+suffix
    paths = [Path(p)/leaf for p in dirs.values()]
    props = [f'{d}Directory={leaf}' for d in dirs]
    if suffix == 'private':
        props += [f'{d}DirectoryMode=0700' for d in dirs]
    else:
        unit('absent', 'dirs', 'User=nobody', args=paths)
    unit(suffix+'dirs', 'dirs', 'User=nobody', *props, args=paths)

# A minimal chroot avoids other namespace options that imply MountAPIVFS.
root = work/'root'
for sub in ('proc', 'dev', 'sys', 'run'):
    (root/sub).mkdir(parents=True)
deps = subprocess.check_output(['ldd', '/bin/dash'], text=True)
for src in ['/bin/dash', *re.findall(r'/[^\s()]+', deps)]:
    dst = root/src[1:]
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src, dst)
(root/'test').write_text('''if [ -r /proc/self/status ] && [ -d /sys/kernel ] && [ -c /dev/null ]; then
  echo true
elif [ ! -e /proc/self ] && [ ! -e /sys/kernel ] && [ ! -e /dev/null ]; then
  echo false
else
  echo null
fi
''')
for mode in ('no', 'yes'):
    unit('api'+mode, '', 'RootDirectory='+str(root), 'MountAPIVFS='+mode,
         command='/bin/dash /test')

class Unavailable(Exception):
    pass

def run(key):
    name = names[key]
    if subprocess.run(['systemctl', 'start', name]).returncode:
        subprocess.run(['journalctl', '-b', '-u', name, '-n', '12', '--no-pager'])
        raise RuntimeError(name+' failed')
    value = json.loads((work/(key+'.json')).read_text())
    print(f'  {key}: {value}', flush=True)
    return value

def check(label, ok, reason='unexpected contrast'):
    results[label] = 'PASS' if ok else 'FAIL'
    print(results[label], label, '' if ok else reason, flush=True)

groups = []
minimums = {}

def group(labels, minimum, fn):
    groups.append((labels, fn))
    for label in labels:
        if label in minimums:
            raise ValueError(f'duplicate probe: {label}')
        minimums[label] = minimum[label] if isinstance(minimum, dict) else minimum

def exercise(labels, fn):
    # A shared probe requires every directive in its unit to be understood.
    minimum = max(minimums[label] for label in labels)
    try:
        if version < minimum:
            raise Unavailable(f'requires systemd >= {minimum}')
        fn(*labels)
    except Exception as e:
        for label in labels:
            if label not in results:
                results[label] = 'UNAVAILABLE' if isinstance(e, Unavailable) else 'FAIL'
                print(results[label], label, str(e), flush=True)

def paths(noexec, masked, exception):
    base, blocked = run('paths0'), run('paths1')
    check(noexec, base[:2] == ['ok']*2 and blocked[:2] == ['EACCES']*2)
    check(masked, base[2] == 'ok' and blocked[2] in ('EACCES', 'ENOENT'))
    check(exception, results[noexec] == 'PASS' and run('exception') == ['EACCES', 'ok', 'ok'])

def cgroup_v2():
    if not Path('/sys/fs/cgroup/cgroup.controllers').exists():
        raise Unavailable('cgroup v2 missing')

def bpf():
    if '-BPF_FRAMEWORK' in build:
        raise Unavailable('systemd built with -BPF_FRAMEWORK')
    cgroup_v2()

def binds(deny, allow):
    bpf()
    base, blocked = run('bind0'), run('bind1')
    check(deny, base == ['ok']*2 and blocked == ['EPERM']*2)
    check(allow, results[deny] == 'PASS' and run('allow') == ['ok', 'EPERM'])

def network(label):
    bpf()
    observations = []
    for key in ('udp0', 'udp1', 'udp2'):
        status = run(key)
        try:
            received = receiver.recv(128).decode()
        except TimeoutError:
            received = None
        observations.append((status, received))
    print('  loopback:', observations)
    check(label, observations[0] == ('ok', tag+'udp0') and
          observations[1] in [('ok', None), ('EPERM', None), ('EACCES', None)] and
          observations[2] == ('ok', tag+'udp2'))

def mounts(label):
    base = run('mount0')
    if not os.path.ismount(work/'mnt'):
        raise Unavailable('baseline mount did not propagate')
    subprocess.run(['umount', work/'mnt'], check=True)
    private = run('mount1')
    check(label, base[1] and private[1] and base[0] != private[0]
          and not os.path.ismount(work/'mnt'))

def hierarchy(strict, private):
    cgroup_v2()
    if not Path('/proc/self/ns/cgroup').exists():
        raise Unavailable('cgroup namespace missing')
    base = run('no')
    for label, mode, expected in [(strict, 'strict', 'EROFS'), (private, 'private', 'ok')]:
        actual = run(mode)
        check(label, base[1] != '/' and base[2] == 'ok' and base[0] != actual[0]
              and actual[1:] == ['/', expected])

def identity(label):
    base, private = run('identity0'), run('identity1')
    check(label, base[0] != private[0] and base[1:] != private[1:]
          and private[1:] == [[[0, 0, 65536]]]*2)

def hostname(label):
    base, private = run('uts0'), run('uts1')
    check(label, base[0] != private[0] and base[1] == base[2] == private[1]
          == socket.gethostname() and private[2] == tag)

def pids(label):
    base, private = run('pid0'), run('pid1')
    check(label, base[0] != private[0] and base[0] == base[1] and base[2]
          and private[0] == private[1] and not private[2])

def temporary(label):
    base, private = run('tmp0'), run('tmp1')
    check(label, all(a[0] and not b[0] and a[1] != b[1] and b[2]
                     for a, b in zip(base, private, strict=True)))

def directories(*labels):
    absent, default = run('absent'), run('defaultdirs')
    for i, d in enumerate(dirs):
        p = Path(dirs[d])/(tag+'-default')/'written'
        check(labels[i], absent[i] is None and default[i] is not None
              and default[i][:2] == [65534, 65534] and default[i][3] == 'ok'
              and (not p.parent.exists() if d == 'Runtime' else p.read_text() == tag))
    private = run('privatedirs')
    for i, d in enumerate(dirs):
        check(labels[i+4], default[i] is not None and default[i][2] == '0o755'
              and private[i] == [65534, 65534, '0o700', 'ok'])

def audit(label):
    since = int(time.time())
    base, logged = run('audit0'), run('audit1')
    if not (base[1] and logged[1]):
        return check(label, False, 'getpgid failed')
    # SECCOMP records may arrive via either the kernel or audit transport.
    for _ in range(6):
        text = subprocess.check_output(['journalctl', '-b', '--since=@'+str(since),
                                        '-o', 'cat', '--no-pager'], text=True, errors='replace')
        def found(pid, suffix):
            return any(re.search(rf'\bpid={pid}\b', line) and
                       tag[-10:]+suffix in line and 'syscall=121 ' in line and
                       ('code=0x7ffc0000' in line or 'SECCOMP' in line or 'type=1326' in line)
                       for line in text.splitlines())
        if found(logged[0], '1'):
            return check(label, not found(base[0], '0'))
        time.sleep(0.4)
    raise Unavailable('getpgid succeeded; no matching seccomp audit record in journal')

group(['NoExecPaths', 'InaccessiblePaths', 'ExecPaths'],
      {'NoExecPaths': 248, 'InaccessiblePaths': 231, 'ExecPaths': 248}, paths)
group(['SocketBindDeny', 'SocketBindAllow'], 249, binds)
group(['RestrictNetworkInterfaces'], 250, network)
group(['RestrictAddressFamilies=~'], 211, lambda k: check(k,
      run('families0') == ['ok', 'ok'] and run('families1') == ['EAFNOSUPPORT', 'ok']))
group(['ProtectProc=noaccess'], 247, lambda k: check(k,
      run('proc0') == ['ok', 'ok'] and run('proc1') in (['EACCES', 'ok'], ['EPERM', 'ok'])))
group(['NoNewPrivileges=yes'], 187, lambda k: check(k, run('nnp0') == 0 and run('nnp1') == 1))
group(['PrivateMounts=yes'], 239, mounts)
group(['MountAPIVFS=yes'], 233, lambda k: check(k, run('apino') is False and run('apiyes') is True))
group(['PrivateTmp=disconnected'], 257, temporary)
group(['ProtectControlGroups=strict', 'ProtectControlGroups=private'], 257, hierarchy)
group(['PrivateUsers=identity'], 257, identity)
group(['ProtectHostname=private'], 258, hostname)
group(['PrivatePIDs=yes'], 257, pids)
directory_gates = {d+'Directory'+suffix: 211 if d == 'Runtime' else 235
                   for suffix in ('', 'Mode') for d in dirs}
group(list(directory_gates), directory_gates, directories)
group(['SystemCallLog'], 247, audit)

def review(*args):
    return json.loads(subprocess.check_output([binary, *args]))['hardening_review']

features = review('features', '--json')
if len(minimums) != 26 or sorted(features) != sorted(minimums):
    raise SystemExit(f'FAIL features: expected {sorted(minimums)}, got {features}')
fixture = work/'review.json'
fixture.write_text(json.dumps({
    'schema_version': 2, 'fixture_id': 'review', 'coverage': 'complete',
    'first_timestamp_unix_ms': 1700000000000, 'last_timestamp_unix_ms': 1700000000000,
    'seen_events': 1, 'dropped_events': 0, 'truncated': False,
    'events': [{'source_id': 'SRC-01', 'event_id': 'evt-0', 'timestamp_unix_ms': 1700000000000,
                'address_family': 'inet', 'args': 'bind endpoint=127.0.0.1:8080 protocol=tcp',
                'outcome': 'success'}],
}))
# Include the VM version and both sides of each advisory's introduction.
targets = {version} | {v for n in minimums.values() for v in (n-1, n)}
for target in sorted(targets):
    rows = review('explain', '--json', '--target-systemd-version', str(target), fixture)
    if sorted(row['setting'] for row in rows) != sorted(minimums):
        raise SystemExit(f'FAIL explain target={target}: unexpected advisory inventory')
    for row in rows:
        minimum = minimums[row['setting']]
        blocked = target < minimum
        expected = 'unsupported' if blocked else 'supported'
        if (row['advisory'] is not True or row['minimum_systemd'] != minimum or
                row['version_compatibility'] != expected or
                (row['status'] == 'version_blocked') != blocked):
            raise SystemExit(f'FAIL explain target={target} expected {expected} since {minimum}: {row}')
print(f'Advisory inventory and version gates verified: 26 labels, {len(targets)} targets', flush=True)

subprocess.run(['systemctl', 'daemon-reload'], check=True)
for labels, fn in groups:
    exercise(labels, fn)
counts = {s: list(results.values()).count(s) for s in ('PASS', 'UNAVAILABLE', 'FAIL')}
print('review matrix:', counts)
sys.exit(int(len(results) != 26 or counts['FAIL'] != 0))
PY
