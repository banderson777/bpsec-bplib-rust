"""Circular test orbits in a common inertial frame, distances in km and time in s."""
from math import cos, sin, sqrt, pi, radians, dist

EARTH, MOON, DISTANCE = 6371., 1737.4, 384400.
# Representative station coordinates, not mission ephemerides or survey locations.
SITES = {40: (64.9, -147.5), 41: (37.94, -75.47), 42: (-35.4, 149.0), 43: (35.7, 139.7)}
SOURCES = {10: (0, 0), 11: (0, 120), 12: (0, -120), 13: (65, 0)}
NAMES = dict(zip(range(10, 14), ('LUN1','LUN2','LUN3','LUN4')))
NAMES.update({20:'Lunar-EQ-0',21:'Lunar-EQ-120',22:'Lunar-EQ-240',23:'Lunar-polar',
              30:'LEO-0',31:'LEO-180',40:'Alaska',41:'Wallops',42:'Australia',43:'Japan',
              60:'Cloud-1',61:'Cloud-2',50:'MOC1',51:'MOC2',52:'MOC3',53:'MOC4'})
# Four mission traffic classes exercise every node. Endpoints are matched LUN/MOC pairs.
LANES = [(10,20,30,41,60,50), (11,21,31,42,61,51), (12,22,30,43,60,52),
         (13,23,40,61,53)]


def surface(radius, lat, lon, angle=0, center=0):
    """Place a surface site on a rotating sphere."""
    lat, lon = radians(lat), radians(lon) + angle
    return center + radius*cos(lat)*cos(lon), radius*cos(lat)*sin(lon), radius*sin(lat)


def orbit(radius, mu, t, phase, inclination, center=0):
    """Circular two-body position; phase is initial argument of latitude."""
    angle = t*sqrt(mu/radius**3) + radians(phase)
    inc = radians(inclination)
    return center+radius*cos(angle), radius*sin(angle)*cos(inc), radius*sin(angle)*sin(inc)


def position(node, t):
    """Return position in a simplified fixed Earth–Moon line of centers."""
    if node in SOURCES:
        return surface(MOON, *SOURCES[node], center=DISTANCE)
    if node in SITES:
        return surface(EARTH, *SITES[node], angle=2*pi*t/86164)
    if 20 <= node <= 23:
        return orbit(MOON+300, 4902.8, t, [0,120,240,65][node-20],
                     90 if node == 23 else 0, DISTANCE)
    return orbit(EARTH+1900, 398600.4, t, (node-30)*180, 0)


def visible(a, b):
    """A straight path must clear both spherical bodies; the horizon mask is zero."""
    delta = tuple(y-x for x,y in zip(a,b))
    length2 = sum(x*x for x in delta)
    for center, radius in [(0,EARTH),(DISTANCE,MOON)]:
        p = (a[0]-center, a[1], a[2])
        k = max(0,min(1,-sum(x*y for x,y in zip(p,delta))/length2))
        if sum((x+k*y)**2 for x,y in zip(p,delta)) < (radius-1e-6)**2:
            return False
    return True


def windows(a,b,start,seconds,scale):
    """Sample every 15 simulated seconds; keep intervals bounded by visible samples."""
    if a >= 40 and b >= 40:
        return [(start,start+round(seconds*1000/scale),1)]
    first = None
    last = 0
    longest = 0.
    result = []
    for t in range(0,seconds+1,15):
        p,q=position(a,t),position(b,t)
        if visible(p,q):
            if first is None:
                first=t
            last=t
            longest=max(longest,dist(p,q))
        if first is not None and (last != t or t+15 > seconds):
            if last>first:
                result.append((start+round(first*1000/scale),start+round(last*1000/scale),
                               max(1,round(longest/299792.458*1000/scale))))
            first=None
            longest=0.
    return result
