import copy
import json
import unittest
from render import HERE, LAB, render

class GeoTests(unittest.TestCase):
    def setUp(self):
        self.p = json.loads((HERE / "policy.json").read_text())
    def zone(self, p=None):
        return render(self.p if p is None else p,*LAB,2027010201)["domains"][0]
    def test_exact_snapshot(self):
        self.assertEqual(len(self.p["uk_country_codes"]),208)
        for c in ["GB", "US", "DE", "KZ", "RS", "CA", "JP", "SE", "UA"]:
            self.assertIn(c,self.p["uk_country_codes"])
        for c in ["RU", "BY", "CN", "IR", "KP", "SY", "ZZ"]:
            self.assertNotIn(c,self.p["uk_country_codes"])
    def test_targets(self):
        z=self.zone()
        self.assertEqual(len(z["records"]),212)
        for c in self.p["uk_country_codes"]:
            self.assertEqual(z["records"][c.lower()+".target.geo.lab.test"],[{"a":LAB[1]}])
        self.assertEqual(z["records"]["fallback.geo.lab.test"],[{"a":LAB[2]}])
        self.assertEqual(z["services"]["route.geo.lab.test"],["%cc.target.geo.lab.test","fallback.geo.lab.test"])
    def test_default_and_duplicates_fail(self):
        for c in ["RU","ZZ","gb","GB", "A"]:
            bad=copy.deepcopy(self.p)
            bad["uk_country_codes"].append(c)
            with self.assertRaises(ValueError): self.zone(bad)
        bad=copy.deepcopy(self.p); bad["default"]="uk"
        with self.assertRaises(ValueError): self.zone(bad)
    def test_live_requires_explicit_mode(self):
        with self.assertRaises(ValueError):
            render(self.p,"geo.example.org",*LAB[1:],2027010201)
        with self.assertRaises(ValueError):
            render(self.p,*LAB,2027010201,live=True)
    def test_distinct_origins_and_ns(self):
        with self.assertRaises(ValueError):
            render(self.p,LAB[0],LAB[1],LAB[1],*LAB[3:],2027010201)
        with self.assertRaises(ValueError):
            render(self.p,*LAB[:4],LAB[3],2027010201)
    def test_invalid_serial_and_ip(self):
        with self.assertRaises(ValueError): render(self.p,*LAB,0)
        with self.assertRaises(ValueError): render(self.p,LAB[0],"127.0.0.1",*LAB[2:],2027010201)
    def test_deterministic(self):
        r=copy.deepcopy(self.p); r["uk_country_codes"].reverse()
        self.assertEqual(self.zone(),self.zone(r))

if __name__=="__main__":
    unittest.main()
