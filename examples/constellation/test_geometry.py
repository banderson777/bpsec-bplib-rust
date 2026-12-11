"""Checks on orbital geometry independent of the Rust route selector."""
from math import acos, degrees, dist, isclose
import unittest
from geometry import position, visible, windows, EARTH, DISTANCE, MOON


class GeometryTests(unittest.TestCase):
    def test_phase_and_inclination(self):
        for t in (0,500,5400):
            v=[position(n,t) for n in (20,21,22)]
            for a,b in zip(v,v[1:]+v[:1]):
                cosine=sum((i-c)*(j-c) for i,j,c in zip(a,b,(DISTANCE,0,0)))/(MOON+300)**2
                self.assertAlmostEqual(degrees(acos(cosine)),120)
                self.assertEqual(a[2],0)
            self.assertAlmostEqual(dist(position(30,t),position(31,t)),2*(EARTH+1900))
        self.assertGreater(abs(position(23,0)[2]),.8*(MOON+300))

    def test_alaska_horizon(self):
        for n in (30,31):
            self.assertEqual(windows(n,40,0,86400,1500),[])
        self.assertTrue(windows(23,40,0,86400,1500))
        self.assertTrue(windows(30,41,0,86400,1500))

    def test_occultation_and_contact_bounds(self):
        self.assertFalse(visible((EARTH,0,0),(-EARTH-1900,0,0)))
        self.assertFalse(visible((DISTANCE+MOON,0,0),(0,EARTH,0)))
        for a,b,delay in windows(10,20,1000,14400,1500):
            self.assertGreaterEqual(a,1000)
            self.assertLessEqual(b,10600)
            self.assertLess(a,b)
            self.assertGreater(delay,0)


if __name__=='__main__':
    unittest.main()
