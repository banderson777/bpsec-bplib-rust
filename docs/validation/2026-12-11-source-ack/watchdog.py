"""Rerun deadlock-sensitive paths with an external watchdog for each test."""
import json
import subprocess as sp
import time

if not __debug__:
    raise RuntimeError('Keep assertions enabled')


def exe(kind, name):
    """Get the exact test binary from cargo, including feature-specific hashes."""
    results=sp.check_output(["cargo","test","--locked","--no-run","--message-format=json",kind,name], text=True)
    paths=[r["executable"] for r in map(json.loads,results.splitlines()) if r.get("executable") and r["target"]["name"] == name and r["profile"]["test"]]
    assert len(paths)==1, paths
    return paths[0]


memory=exe("--test","memory")
app=exe("--example","cfs_bpnode_app")
host=exe("--test","host_custody")
tests = [
     (100, memory, 'crossed_tcpcl_offers_cannot_wait_for_each_others_memory'),
     (100, app, 'events::tests::graph_shutdown_wakes_receivers_before_joining_dispatcher'),
     (100, memory, 'release_wakes_only_eligible_senders'),
     (10, host, 'bounded_offer_lock_preserves_eligibility_and_retry_authority'),
     (3, app, 'tests::tcpcl_retains_custody_until_matching_downstream_acceptance'),
     (20, app, 'tests::inbound_data_commits_while_outbound_ack_is_pending')
]
for rounds, target, name in tests:
    peak = 0
    for iteration in range(rounds):
        t=time.monotonic()
        p=sp.run([target,'--exact',name],stdout=sp.PIPE,stderr=sp.STDOUT,timeout=15,text=True)
        peak=max(peak,time.monotonic()-t)
        assert p.returncode==0 and '1 passed' in p.stdout,(iteration,name,p.stdout)
    print(rounds, name, round(peak, 3), flush=True)
