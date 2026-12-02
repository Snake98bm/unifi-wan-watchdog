"""The logic tests run without the HTTP libraries: when requests / urllib3 aren't installed, stand-ins are put in
their place so `import unifi` works. When they are installed, the real ones are used."""
import sys
import types


def stub_http():
    for name in ("requests", "urllib3"):
        if name in sys.modules:
            continue
        try:
            __import__(name)
            continue
        except ImportError:
            pass
        stub = types.ModuleType(name)
        stub.Session = object
        stub.RequestException = Exception
        stub.exceptions = types.SimpleNamespace(InsecureRequestWarning=Warning, SSLError=OSError)
        stub.disable_warnings = lambda *a: None
        sys.modules[name] = stub
        if name == "requests":
            adapters = types.ModuleType("requests.adapters")
            adapters.HTTPAdapter = object
            stub.adapters = adapters
            sys.modules["requests.adapters"] = adapters
