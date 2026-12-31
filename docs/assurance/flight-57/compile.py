# SPDX-License-Identifier: Apache-2.0
"""Build each distinct native Rust archive using arguments from the pinned make recipe."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


def digest(path):
    """Hash the original artifact before another configuration reuses the output name."""
    with path.open('rb') as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
        return h.hexdigest()


def plan():
    """Read every switch selection from make and group only equal resolved profiles and flags."""
    groups = {}
    for profile in ('compact', 'release', 'dev'):
        for n in range(2, 64):
            bits = f'{n:06b}'
            args = ['BPNODE_'+k+'='+v for k, v in zip(
                ['STCP','TCPCL','LTP','EPP','SPP','PAUSE'], bits, strict=True)]
            recipe = subprocess.check_output(['make','-n','-f','examples/Makefile.cfs',
                'cfs_bpnode_app','CFE_FLAGS=/dev/null','CARGO=cargo','BPNODE_PROFILE='+profile,
                *args], text=True)
            command, = [shlex.split(line) for line in recipe.splitlines() if line.startswith('cargo build ')]
            features = sorted({f for k, v in zip(command, command[1:])
                               if k == '--features' for f in v.split(',')})
            name = profile+'-'+'-'.join(features)
            item = groups.setdefault(name, dict(profile=profile, flags=features, selections=[],
                                                 command=command[:command.index('--target-dir')]))
            item['selections'].append(profile+'-'+bits)
    if len(groups) != 138:
        raise ValueError('unexpected configuration count')
    return groups


def build(out, lane, jobs):
    """Keep target directories private and capture Cargo artifacts and Rust dependencies."""
    target = out/lane
    env = dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0')
    for name in ['RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','DECISION_FILE','RUST_TEST_THREADS']:
        env.pop(name, None)
    for name, item in jobs:
        folder = out/'archives'/name
        if (folder/'record.json').exists():
            if digest(folder/'rust.a') != json.loads((folder/'record.json').read_bytes())['sha256']:
                raise ValueError(name)
            continue
        folder.mkdir(exist_ok=True)
        with (folder/'output').open('wb') as stdout, (folder/'log').open('wb') as stderr:
            subprocess.run([*item['command'],'--target-dir',str(target),'--offline','--message-format=json'],
                           stdout=stdout,stderr=stderr,env=env,check=True)
        messages = [json.loads(s) for s in (folder/'output').read_bytes().splitlines()]
        artifacts = {m['target']['name']:m for m in messages if m['reason']=='compiler-artifact'
                     and m['target']['name'] in ('bpsec_bplib_rust','bpsec_crypto','cfs_bpnode_app')}
        app = artifacts['cfs_bpnode_app']
        if (not messages[-1].get('success') or len(artifacts)!=3 or app['profile']['test'] or
                any(m['reason']=='compiler-message' and m['message']['level'] in ('error','warning')
                    for m in messages)):
            raise ValueError(name)
        ssl, = [m for m in messages if m['reason']=='build-script-executed'
                and 'openssl-sys' in m['package_id']]
        if 'osslconf="OPENSSL_NO_EC2M"' not in ssl['cfgs']:
            raise ValueError(('unexpected target OpenSSL configuration',ssl['cfgs']))
        item['openssl_cfg'] = ssl['cfgs']
        lib, = map(Path,app['filenames'])
        if lib.name != 'libcfs_bpnode_app.a':
            raise ValueError(lib)
        shutil.copyfile(lib,folder/'rust.a')
        shutil.copyfile(lib.with_suffix('.d'),folder/'rust.d')
        item.update(sha256=digest(folder/'rust.a'), deps=digest(folder/'rust.d'),
                    cargo=digest(folder/'output'), resolved={k:v['features'] for k,v in artifacts.items()},
                    target=app['target']['name'], options=app['profile'])
        (folder/'record.json').write_text(json.dumps(item,sort_keys=True)+'\n')
        print(lane, name, flush=True)


def run(out, lanes):
    """Share only dependency caches within each lane, with limited simultaneous jobs."""
    (out/'archives').mkdir(parents=True,exist_ok=False)
    groups = plan()
    with concurrent.futures.ThreadPoolExecutor(max_workers=lanes) as pool:
        futures = []
        for profile, count in [('compact',4), ('release',2), ('dev',1)]:
            items = [(k,v) for k,v in groups.items() if v['profile']==profile]
            for i in range(count):
                futures.append(pool.submit(build,out,profile+str(i),items[i::count]))
        for future in futures:
            future.result()


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve(),int(sys.argv[2]))
