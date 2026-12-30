import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'server'))
sys.path.insert(0, os.path.join(ROOT, 'server', 'kigrate', '_vendor'))       # ksocle figé, comme dans l'appli
_tmp = tempfile.mkdtemp(prefix='kigrate-tests-')
os.environ.setdefault('KIGRATE_DONNEES', os.path.join(_tmp, 'var'))
os.environ.setdefault('KIGRATE_ETC', os.path.join(_tmp, 'etc'))
os.environ.setdefault('KIGRATE_NO_WORKERS', '1')
os.environ.setdefault('KIGRATE_SIMULATION', '1')
