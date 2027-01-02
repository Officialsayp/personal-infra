#!/usr/bin/env python3
"""Protocol-only tests; no production host, credentials, DNS, Nginx or CI."""
import copy
from contextlib import nullcontext
import unittest
from dual_origin import Engine, IPS, deploy, recover, hash_inventory, make_tx, sha

OLD = "1" * 40
NEW = "2" * 40
RAW = b"synthetic archive"
RUN = "123"
ATTEMPT = "1"


class Store:
    def __init__(self):
        self.j = None

    def read(self):
        return copy.deepcopy(self.j)

    def write(self, journal):
        self.j = copy.deepcopy(journal)


class Backend:
    def __init__(self):
        self.active = OLD
        self.releases = {OLD: {"index.html": b"old"}}
        self.events = []
        self.fail_smoke = None
        self.fail_assets = False
        self.crash_switch = False

    def lock(self):
        return nullcontext()

    def current(self):
        return self.active, self.inventory(self.active)

    def inventory(self, release):
        return hash_inventory(self.releases[release])

    def stage(self, txn, raw):
        assert self.active == OLD
        assert raw == RAW
        self.events.append("stage")
        self.releases[txn["candidate"]] = {"index.html": b"new"}
        return self.inventory(txn["candidate"])

    def protect(self, previous, candidate):
        self.events.append("protect")

    def check_assets(self, previous, candidate):
        if self.fail_assets:
            raise RuntimeError("asset unavailable")

    def smoke(self, release, legacy=False):
        if release == self.fail_smoke:
            raise RuntimeError("bad smoke")
        assert self.active == release

    def switch(self, release):
        self.events.append("switch:" + release)
        self.active = release
        if self.crash_switch and release == NEW:
            raise RuntimeError("crash after switch")


class Test(unittest.TestCase):
    def setUp(self):
        self.backends = {origin: Backend() for origin in IPS}
        self.stores = {origin: Store() for origin in IPS}
        self.engines = {key: Engine("max", backend, self.stores[key]) for key, backend in self.backends.items()}
        self.events = []
        self.ack_loss = None
        self.offline = set()

    def call(self, origin, op, tx=None, raw=None):
        self.events.append((origin, op))
        if origin in self.offline:
            raise RuntimeError("origin unavailable")
        result = self.engines[origin].run(op, tx, raw)
        if self.ack_loss == (origin, op):
            self.ack_loss = None
            self.offline.add(origin)
            raise RuntimeError("lost ack and connection")
        return result

    def deploy(self, main_tip=lambda: None, public_probe=lambda: None):
        return deploy("max", self.call, RAW, NEW, RUN, ATTEMPT, main_tip, public_probe)

    def assert_baseline(self):
        for backend in self.backends.values():
            self.assertEqual(backend.active, OLD)

    def test_exact_success_both_stage_before_first_switch(self):
        result = self.deploy()
        self.assertEqual([x["current"] for x in result.values()], [NEW, NEW])
        self.assertEqual([x["journal"]["phase"] for x in result.values()], ["COMMITTED", "COMMITTED"])
        self.assertLess(self.events.index(("uk", "prepare")), self.events.index(("ru", "activate")))
        self.assertLess(self.events.index(("uk", "verify")), self.events.index(("ru", "commit")))

    def test_divergence_refuses_before_stage(self):
        self.backends["uk"].releases[OLD]["index.html"] = b"other"
        with self.assertRaisesRegex(RuntimeError, "ORIGIN DIVERGENCE"):
            self.deploy()
        self.assertNotIn(("ru", "prepare"), self.events)
        self.assert_baseline()

    def test_second_origin_stage_asset_failure_no_switch(self):
        self.backends["uk"].fail_assets = True
        with self.assertRaisesRegex(RuntimeError, "both baselines verified"):
            self.deploy()
        self.assert_baseline()
        self.assertNotIn(("ru", "activate"), self.events)

    def test_second_origin_smoke_failure_restores_both(self):
        self.backends["uk"].fail_smoke = NEW
        with self.assertRaisesRegex(RuntimeError, "both baselines verified"):
            self.deploy()
        self.assert_baseline()
        self.assertEqual(self.stores["ru"].j["phase"], "ROLLED_BACK")
        self.assertEqual(self.stores["uk"].j["phase"], "ROLLED_BACK")

    def test_switch_crash_recovers_from_intent(self):
        self.backends["uk"].crash_switch = True
        with self.assertRaisesRegex(RuntimeError, "both baselines verified"):
            self.deploy()
        self.assert_baseline()

    def test_lost_activation_ack_recovers_explicitly_after_partition(self):
        self.ack_loss = ("ru", "activate")
        with self.assertRaisesRegex(RuntimeError, "OUTCOME UNKNOWN"):
            self.deploy()
        txn = self.stores["ru"].j["transaction"]
        self.assertEqual(self.stores["ru"].j["phase"], "ACTIVE")
        self.offline.clear()
        with self.assertRaisesRegex(RuntimeError, "ORIGIN DIVERGENCE"):
            self.deploy()
        recover("max", self.call, txn["tx"])
        self.assert_baseline()

    def test_lost_commit_ack_is_not_success(self):
        self.ack_loss = ("ru", "commit")
        with self.assertRaisesRegex(RuntimeError, "OUTCOME UNKNOWN"):
            self.deploy()
        txn = self.stores["ru"].j["transaction"]
        self.assertEqual(self.stores["ru"].j["phase"], "COMMITTED")
        self.offline.clear()
        recover("max", self.call, txn["tx"])
        self.assert_baseline()
        self.assertEqual(self.stores["ru"].j["phase"], "ROLLED_BACK")

    def test_main_tip_changes_after_stage(self):
        n = 0
        def tip():
            nonlocal n
            n += 1
            if n == 2:
                raise RuntimeError("obsolete")
        with self.assertRaisesRegex(RuntimeError, "both baselines verified"):
            self.deploy(tip)
        self.assert_baseline()
        self.assertNotIn(("ru", "activate"), self.events)

    def test_public_edge_failure_rolls_back_before_commit(self):
        def fail():
            raise RuntimeError("public edge mismatch")
        with self.assertRaisesRegex(RuntimeError, "both baselines verified"):
            self.deploy(public_probe=fail)
        self.assert_baseline()
        self.assertNotIn(("ru", "commit"), self.events)

    def test_mutated_candidate_refuses_activation(self):
        engine = self.engines["ru"]
        tx = make_tx("max", NEW, RUN, ATTEMPT, sha(RAW), engine.run("status"))
        engine.run("prepare", tx, RAW)
        self.backends["ru"].releases[NEW]["index.html"] = b"mutated"
        with self.assertRaisesRegex(RuntimeError, "Staged candidate changed"):
            engine.run("activate", tx)
        self.assert_baseline()

    def test_old_transaction_cannot_override_new_baseline(self):
        self.deploy()
        tx = self.stores["ru"].j["transaction"]
        self.backends["ru"].releases["3"*40] = {"index.html": b"later"}
        self.backends["ru"].active = "3"*40
        with self.assertRaisesRegex(RuntimeError, "Current outside transaction"):
            self.engines["ru"].run("rollback", tx)
        self.assertEqual(self.backends["ru"].active, "3"*40)

    def test_wrong_archive_never_stages(self):
        engine = self.engines["ru"]
        tx = make_tx("max", NEW, RUN, ATTEMPT, sha(RAW), engine.run("status"))
        with self.assertRaisesRegex(RuntimeError, "Invalid archive"):
            engine.run("prepare", tx, b"tampered")
        self.assertIsNone(self.stores["ru"].j)
        self.assert_baseline()

    def test_same_release_id_not_enough(self):
        self.backends["uk"].releases[OLD]["index.html"] = b"not identical"
        with self.assertRaisesRegex(RuntimeError, "ORIGIN DIVERGENCE"):
            self.deploy()

if __name__ == "__main__":
    unittest.main()
