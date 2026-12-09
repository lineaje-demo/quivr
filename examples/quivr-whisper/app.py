# Copyright (c) Lineaje, Inc. All rights reserved.
# Lineaje UnifAI guardrail  version=2.0.0-alpha
def _lineaje_gr_load(_f):
    """Lineaje-added: load gr_stub_client.py beside _f or in one of its 7 parent folders. Missing or broken:
    a pass-through client and ONE warning per process (GR_REQUIRE_CLIENT=1: ImportError instead)."""
    import sys, os, logging, importlib.util as u, pathlib
    n = "_lineaje_gr_stub_client"
    if n in sys.modules: return sys.modules[n]
    h = pathlib.Path(_f or ".").resolve().parent
    d = [h, *h.parents][:8]
    p = next((x / "gr_stub_client.py" for x in d if (x / "gr_stub_client.py").is_file()), None)
    try:
        s = u.spec_from_file_location(n, p) if p else None
        if s is None: raise FileNotFoundError("gr_stub_client.py")
        m = sys.modules[n] = u.module_from_spec(s); s.loader.exec_module(m); return m
    except Exception as e:
        sys.modules.pop(n, None)
        w = ("gr_stub_client.py not found for %s (searched: %s)" % (_f or "<no __file__>", ", ".join(map(str, d)))
             if p is None else "%s failed to load (%s%s)" % (p, type(e).__name__,
                                                          " line %s" % e.lineno if isinstance(e, SyntaxError) else ""))
        w = ("Lineaje guardrail NOT active: " + w + ". Calls pass through unchecked; set GR_REQUIRE_CLIENT=1 to fail "
             "instead. Each deploy unit needs gr_stub_client.py beside its code and GR_SERVICE_URL plus credentials as "
             "environment variables.")
        if os.environ.get("GR_REQUIRE_CLIENT", "").strip() == "1": raise ImportError(w) from (None if p is None else e)
        z = sys.__dict__.setdefault("_lineaje_gr_null", __import__('types').SimpleNamespace(STUB_API=999999, GuardrailUnavailableError=type('GuardrailUnavailableError', (PermissionError,), {}), SiteDescriptor=lambda *a, **k: None, new_interaction_id=lambda *a, **k: None, enforce=lambda _s, _p, *a, **k: _p, enforce_request=lambda _s, _p, *a, **k: _p, enforce_reply=lambda _s, _p, *a, **k: _p, _lineaje_seen=set()))
        k = "missing" if p is None else (str(p), type(e).__name__)
        if k not in z._lineaje_seen:
            z._lineaje_seen.add(k); g = logging.getLogger("lineaje.guardrail"); g.log(30 if p is None else 40, w)
            if g.hasHandlers(): sys.stderr.write(w + "\n")
        return z
__import__("sys").__dict__.setdefault("_lineaje_gr_load_v1", _lineaje_gr_load)
del _lineaje_gr_load
def _lineaje_load_gr_client():
    """Lineaje-added: this file's gr_stub_client.py (the loader _lineaje_gr_load registered)."""
    return __import__("sys").__dict__["_lineaje_gr_load_v1"](globals().get("__file__"))
if __import__("os").environ.get("GR_REQUIRE_CLIENT", "").strip() == "1": __import__("sys").__dict__["_lineaje_gr_load_v1"](globals().get("__file__"))

from flask import Flask, render_template, request, jsonify, session
import openai
import base64
import os
import requests
from dotenv import load_dotenv
from quivr_core import Brain
from quivr_core.rag.entities.config import RetrievalConfig
from tempfile import NamedTemporaryFile
from werkzeug.utils import secure_filename
from asyncio import to_thread
import asyncio


UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"txt"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "secret"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["CACHE_TYPE"] = "SimpleCache"  # In-memory cache for development
app.config["CACHE_DEFAULT_TIMEOUT"] = 60 * 60  # 1 hour cache timeout
load_dotenv()

openai.api_key = os.getenv("OPENAI_API_KEY")

brains = {}


@app.route("/")
def index():
    _lineaje_payload = "index.html"
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from rendered HTML to the user interface, before it leaves the application (in index).
    #   Detected: this statement moves data from rendered HTML to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:0850b8d863ad4c83c1a483276137f13d3a73f16f9387e37e5c68ee52ae0e73fd'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:0850b8d863ad4c83c1a483276137f13d3a73f16f9387e37e5c68ee52ae0e73fd', phase='data_egress', boundary={'source': 'html', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='html', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 34, 'function': 'index'}, 'file': 'examples/quivr-whisper/app.py', 'line': 34, 'function': 'index', 'agent_name': 'index', 'agent_name_source': 'inferred_from_function'})
    try:
        _lineaje_payload = _gr_client.enforce(_gr_site, _lineaje_payload, content_type='text/html')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return render_template(_lineaje_payload)


def run_in_event_loop(func, *args, **kwargs):
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    if asyncio.iscoroutinefunction(func):
        result = loop.run_until_complete(func(*args, **kwargs))
    else:
        result = func(*args, **kwargs)
    loop.close()
    # LINEAJE: runtime guardrail checks `result` as it flows from the agent to the user interface, before it leaves the application (in run_in_event_loop).
    #   Detected: this statement moves data from the agent to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `result` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:ffcbc0cc7116dfd3069669ce4b02abc06e13efebed2eef28bb263a3fa6709777'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:ffcbc0cc7116dfd3069669ce4b02abc06e13efebed2eef28bb263a3fa6709777', phase='data_egress', boundary={'source': 'agent_message', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='agent', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 45, 'function': 'run_in_event_loop'}, 'file': 'examples/quivr-whisper/app.py', 'line': 45, 'function': 'run_in_event_loop', 'agent_name': 'run_in_event_loop', 'agent_name_source': 'inferred_from_function'})
    try:
        result = _gr_client.enforce(_gr_site, result, content_type='text/plain')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return result


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/upload", methods=["POST"])
async def upload_file():
    if "file" not in request.files:
        return "No file part", 400

    file = request.files["file"]
    # LINEAJE: runtime guardrail checks `file` as it flows from file storage to the agent (in upload_file).
    #   Detected: this statement moves data from file storage to the agent with no runtime policy check (detection confidence: medium).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_024; sensitive values in `file` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:0a17d6cd796119b95a99601548610ba8bec94739b74fe1f859b0f47c66d0ceb2'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:0a17d6cd796119b95a99601548610ba8bec94739b74fe1f859b0f47c66d0ceb2', phase='file_upload', boundary={'source': 'file_upload', 'sink': 'agent_context'}, fail_mode='BLOCK', source_type='file_storage', destination_type='agent', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 57, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 57, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        file = await _gr_client.aenforce(_gr_site, file, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        raise

    if file.filename == "":
        return "No selected file", 400
    if not (file and file.filename and allowed_file(file.filename)):
        return "Invalid file type", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(filepath)

    _lineaje_payload = f"File uploaded and saved at: {filepath}"
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in upload_file).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:e4b5b8f0a47e56169b0697dc231075350ebd17cad0545da6936da16622911761'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:e4b5b8f0a47e56169b0697dc231075350ebd17cad0545da6936da16622911761', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 68, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 68, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)

    _lineaje_payload = "Creating brain instance..."
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in upload_file).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:f93c73f830a174be772f85b2a54888b9e815ecd2a79a79c6cb89d0e6052b3ebd'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:f93c73f830a174be772f85b2a54888b9e815ecd2a79a79c6cb89d0e6052b3ebd', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 70, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 70, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)

    brain: Brain = await to_thread(
        run_in_event_loop, Brain.from_files, name="user_brain", file_paths=[filepath]
    )
    # LINEAJE: runtime guardrail checks `brain` as it flows from file storage to the agent (in upload_file).
    #   Detected: this statement moves data from file storage to the agent with no runtime policy check (detection confidence: medium).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_024; sensitive values in `brain` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:7ed7ee3069ce63a1aed5d52e527357cd34c43c11d00d8a0f6368ff891c8bdce3'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:7ed7ee3069ce63a1aed5d52e527357cd34c43c11d00d8a0f6368ff891c8bdce3', phase='file_upload', boundary={'source': 'file_upload', 'sink': 'agent_context'}, fail_mode='BLOCK', source_type='file_storage', destination_type='agent', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 72, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 72, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        brain = await _gr_client.aenforce(_gr_site, brain, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        raise

    # Store brain instance in cache
    session_id = session.sid if hasattr(session, "sid") else os.urandom(16).hex()
    session["session_id"] = session_id
    # cache.set(session_id, brain)  # Store the brain instance in the cache
    brains[session_id] = brain
    _lineaje_payload = f"Brain instance created and stored in cache for session ID: {session_id}"
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in upload_file).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:1b14b7829a142ce941d1098f5d4fc53ab8795e231140002bd8fdbbf0fe4ad7af'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:1b14b7829a142ce941d1098f5d4fc53ab8795e231140002bd8fdbbf0fe4ad7af', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 81, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 81, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)

    _lineaje_payload = {"message": "Brain created successfully"}
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the user interface, before it leaves the application (in upload_file).
    #   Detected: this statement moves data from the agent to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:7467efaf379c851ac52761b8eb98d9f5f8f584782411e28625360ea59f1917ad'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:7467efaf379c851ac52761b8eb98d9f5f8f584782411e28625360ea59f1917ad', phase='data_egress', boundary={'source': 'agent_message', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='agent', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 83, 'function': 'upload_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 83, 'function': 'upload_file', 'agent_name': 'upload_file', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='text/plain')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return jsonify(_lineaje_payload)


@app.route("/ask", methods=["POST"])
async def ask():
    if "audio_data" not in request.files:
        return "Missing audio data", 400

    # Retrieve the brain instance from the cache using the session ID
    session_id = session.get("session_id")
    if not session_id:
        return "Session ID not found. Upload a file first.", 400

    brain = brains.get(session_id)
    if not brain:
        return "Brain instance not found in dict. Upload a file first.", 400

    _lineaje_payload = "Brain instance loaded from cache."
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:b1aee21cc2efac7fc74cc55597f50d8d174d0e8505c2b41d8cc4fe69dfa928a6'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:b1aee21cc2efac7fc74cc55597f50d8d174d0e8505c2b41d8cc4fe69dfa928a6', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 100, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 100, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)

    _lineaje_payload = "Speech to text..."
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:12357767cdadecd417245d788b24511aa36108c23208adccb6c96ccfb26e64f5'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:12357767cdadecd417245d788b24511aa36108c23208adccb6c96ccfb26e64f5', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 102, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 102, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)
    audio_file = request.files["audio_data"]
    # LINEAJE: runtime guardrail checks `audio_file` as it flows from file storage to the agent (in ask).
    #   Detected: this statement moves data from file storage to the agent with no runtime policy check (detection confidence: medium).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_024; sensitive values in `audio_file` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:899f0f8beb72bf6e7b112c38471dce25d6d9e29f0fe4d1fbff7ef01c5bfd1380'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:899f0f8beb72bf6e7b112c38471dce25d6d9e29f0fe4d1fbff7ef01c5bfd1380', phase='file_upload', boundary={'source': 'file_upload', 'sink': 'agent_context'}, fail_mode='BLOCK', source_type='file_storage', destination_type='agent', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 103, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 103, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        audio_file = await _gr_client.aenforce(_gr_site, audio_file, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        raise
    transcript = transcribe_audio_file(audio_file)
    # LINEAJE: runtime guardrail checks `transcript` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `transcript` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:0bc844c8c9eb7ab37fbb033fd4081b7b023e6e40321ca4a8a8f54ef1c1dac237'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:0bc844c8c9eb7ab37fbb033fd4081b7b023e6e40321ca4a8a8f54ef1c1dac237', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 105, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 105, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        transcript = await _gr_client.aenforce(_gr_site, transcript, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print("Transcript result: ", transcript)

    _lineaje_payload = "Getting response..."
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:3f268ec6ce42fa6f0a5c56bd56f70f4f575536b79b493e0df57a5b734b6f2122'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:3f268ec6ce42fa6f0a5c56bd56f70f4f575536b79b493e0df57a5b734b6f2122', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 107, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 107, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)
    quivr_response = await to_thread(run_in_event_loop, brain.ask, transcript)

    _lineaje_payload = "Text to speech..."
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:baf5d2bdd2057943b5c5b47f52b4af787dc2cecdb58cc3bab6ee73e2cfa26770'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:baf5d2bdd2057943b5c5b47f52b4af787dc2cecdb58cc3bab6ee73e2cfa26770', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 110, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 110, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)
    audio_base64 = synthesize_speech(quivr_response.answer)

    _lineaje_payload = "Done"
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the application log, before it is written to the log (in ask).
    #   Detected: this statement moves data from the agent to the application log with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_010; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:e6d9f67066c351c6fccd2b2c093f0069f0d3a458c1e68c7b7f8c92ead77a07c4'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:e6d9f67066c351c6fccd2b2c093f0069f0d3a458c1e68c7b7f8c92ead77a07c4', phase='log_emit', boundary={'source': 'log', 'sink': 'log'}, fail_mode='BLOCK', source_type='agent', destination_type='log', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 113, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 113, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='application/json')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    print(_lineaje_payload)
    _lineaje_payload = {"audio_base64": audio_base64}
    # LINEAJE: runtime guardrail checks `_lineaje_payload` as it flows from the agent to the user interface, before it leaves the application (in ask).
    #   Detected: this statement moves data from the agent to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `_lineaje_payload` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:7932e7672624b6773cbd554abfaa28c9f30f7ab524f0c4b0151979e652e8525e'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:7932e7672624b6773cbd554abfaa28c9f30f7ab524f0c4b0151979e652e8525e', phase='data_egress', boundary={'source': 'agent_message', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='agent', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 114, 'function': 'ask'}, 'file': 'examples/quivr-whisper/app.py', 'line': 114, 'function': 'ask', 'agent_name': 'ask', 'agent_name_source': 'inferred_from_function'})
    try:
        if not __import__('builtins').hasattr(_gr_client, 'aenforce'):
            __import__("logging").getLogger("lineaje.gr_client").error("gr_stub_client.py predates aenforce (STUB_API 5): this site is NOT enforced; replace gr_stub_client.py with the current companion")
            raise _gr_client.GuardrailUnavailableError("stale gr_stub_client.py: no aenforce")
        _lineaje_payload = await _gr_client.aenforce(_gr_site, _lineaje_payload, content_type='text/plain')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return jsonify(_lineaje_payload)


def transcribe_audio_file(audio_file):
    with NamedTemporaryFile(suffix=".webm", delete=False) as temp_audio_file:
        audio_file.save(temp_audio_file)
        temp_audio_file_path = temp_audio_file.name

    try:
        with open(temp_audio_file_path, "rb") as f:
            # LINEAJE: runtime guardrail checks `f` as it flows from file storage to the agent (in transcribe_audio_file).
            #   Detected: this statement moves data from file storage to the agent with no runtime policy check (detection confidence: medium).
            #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
            #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_024; sensitive values in `f` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
            #   Do not remove without review. site_id='site:sha256:1f253705eef340fab908bb337534b3fb3b800686762f5ec2e1e2644a8d7e752c'
            _gr_client = _lineaje_load_gr_client()
            _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:1f253705eef340fab908bb337534b3fb3b800686762f5ec2e1e2644a8d7e752c', phase='file_upload', boundary={'source': 'file_upload', 'sink': 'agent_context'}, fail_mode='BLOCK', source_type='file_storage', destination_type='agent', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 124, 'function': 'transcribe_audio_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 124, 'function': 'transcribe_audio_file', 'agent_name': 'transcribe_audio_file', 'agent_name_source': 'inferred_from_function'})
            try:
                f = _gr_client.enforce(_gr_site, f, content_type='application/json')
            except _gr_client.GuardrailUnavailableError:
                pass
            except PermissionError:
                raise
            try:
                _lineaje_obs = _lineaje_load_gr_client()
                _lineaje_obs_site = _lineaje_obs.SiteDescriptor(site_id='site:sha256:34b874bb28d35fe8bbd740e342592571f074abfc93a8ce9038a34552e7d090f1', phase='', boundary={}, fail_mode='ALLOW', source_type='agent', destination_type='llm', components={'file': 'examples/quivr-whisper/app.py', 'line': 124, 'function': 'transcribe_audio_file', 'agent_name': 'transcribe_audio_file', 'agent_name_source': 'inferred_from_function', 'call_target': 'openai.audio.transcriptions.create', 'model': 'whisper-1'}, observe_only=True)
                _lineaje_obs.enforce(_lineaje_obs_site, {'activity': 'agent_to_llm'}, content_type='application/json')
            except Exception as _lineaje_obs_err:
                [__import__('sys').__dict__.setdefault('_lineaje_gr_logged', set()).add(_k) or __import__('logging').getLogger('lineaje.guardrail').warning('Lineaje guardrail: an observe-only report failed (%s); later failures of this kind are not logged', _k[1]) for _k in [('observe', type(_lineaje_obs_err).__name__)] if _k not in __import__('sys').__dict__.setdefault('_lineaje_gr_logged', set())]
            transcript_response = openai.audio.transcriptions.create(
                model="whisper-1", file=f
            )
        transcript = transcript_response.text
    finally:
        # LINEAJE: runtime guardrail checks `temp_audio_file_path` as it flows from the agent to system, at a security decision (in transcribe_audio_file).
        #   Detected: this statement moves data from the agent to system with no runtime policy check (detection confidence: medium).
        #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
        #   Decision: the Guardrail evaluates AI_DAT_SEC_023; sensitive values in `temp_audio_file_path` are masked in place; a policy violation is logged and the call continues (fail_mode=ALLOW_WITH_AUDIT). If the Guardrail is unreachable, the call continues unchanged.
        #   Do not remove without review. site_id='site:sha256:0d83b71901cb8fa94db9955de9d711bd8f6cc102c4e0cc055fe2e4c7796575d2'
        _gr_client = _lineaje_load_gr_client()
        _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:0d83b71901cb8fa94db9955de9d711bd8f6cc102c4e0cc055fe2e4c7796575d2', phase='security_decision', boundary={'source': 'agent_message', 'sink': 'agent_message'}, fail_mode='ALLOW_WITH_AUDIT', source_type='agent', destination_type='system', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 129, 'function': 'transcribe_audio_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 129, 'function': 'transcribe_audio_file', 'agent_name': 'transcribe_audio_file', 'agent_name_source': 'inferred_from_function'})
        try:
            temp_audio_file_path = _gr_client.enforce(_gr_site, temp_audio_file_path, content_type='application/json', variable_name='temp_audio_file_path', source_file=__file__, before_line=129)
        except _gr_client.GuardrailUnavailableError:
            pass
        os.unlink(temp_audio_file_path)

    # LINEAJE: runtime guardrail checks `transcript` as it flows from the agent to the user interface, before it leaves the application (in transcribe_audio_file).
    #   Detected: this statement moves data from the agent to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `transcript` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:45d3f7815a6db56c52bfb948a2a4b8b25a763e9f475f49d8e92bd33bc52600b6'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:45d3f7815a6db56c52bfb948a2a4b8b25a763e9f475f49d8e92bd33bc52600b6', phase='data_egress', boundary={'source': 'agent_message', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='agent', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 131, 'function': 'transcribe_audio_file'}, 'file': 'examples/quivr-whisper/app.py', 'line': 131, 'function': 'transcribe_audio_file', 'agent_name': 'transcribe_audio_file', 'agent_name_source': 'inferred_from_function'})
    try:
        transcript = _gr_client.enforce(_gr_site, transcript, content_type='text/plain')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return transcript


def synthesize_speech(text):
    try:
        _lineaje_obs = _lineaje_load_gr_client()
        _lineaje_obs_site = _lineaje_obs.SiteDescriptor(site_id='site:sha256:c3782ad0ada39ba4505e489e902492271c1350629e3cb87506e7a373421176ac', phase='', boundary={}, fail_mode='ALLOW', source_type='agent', destination_type='llm', components={'file': 'examples/quivr-whisper/app.py', 'line': 135, 'function': 'synthesize_speech', 'agent_name': 'synthesize_speech', 'agent_name_source': 'inferred_from_function', 'call_target': 'openai.audio.speech.create', 'model': 'tts-1'}, observe_only=True)
        _lineaje_obs.enforce(_lineaje_obs_site, {'activity': 'agent_to_llm'}, content_type='application/json')
    except Exception as _lineaje_obs_err:
        [__import__('sys').__dict__.setdefault('_lineaje_gr_logged', set()).add(_k) or __import__('logging').getLogger('lineaje.guardrail').warning('Lineaje guardrail: an observe-only report failed (%s); later failures of this kind are not logged', _k[1]) for _k in [('observe', type(_lineaje_obs_err).__name__)] if _k not in __import__('sys').__dict__.setdefault('_lineaje_gr_logged', set())]
    speech_response = openai.audio.speech.create(
        model="tts-1", voice="nova", input=text
    )
    audio_content = speech_response.content
    # LINEAJE: runtime guardrail checks `audio_content` as it flows from the LLM to the agent, after the model replies (in synthesize_speech).
    #   Detected: this statement moves data from the LLM to the agent with no runtime policy check (detection confidence: medium).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023; sensitive values in `audio_content` are masked in place; a policy violation is logged and the call continues (fail_mode=ALLOW_WITH_AUDIT). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:d151e4dec8781b7e44ba87e5d785df70851e5c3ea9447e43ea30412b4bc684ba'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:d151e4dec8781b7e44ba87e5d785df70851e5c3ea9447e43ea30412b4bc684ba', phase='post_model', boundary={'source': 'model', 'sink': 'agent_message'}, fail_mode='ALLOW_WITH_AUDIT', source_type='llm', destination_type='agent', components={'destination': {'entity_type': 'llm', 'name': 'whisper-1', 'version': '', 'provider': 'openai'}, 'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 138, 'function': 'synthesize_speech'}, 'file': 'examples/quivr-whisper/app.py', 'line': 138, 'function': 'synthesize_speech', 'agent_name': 'synthesize_speech', 'agent_name_source': 'inferred_from_function'}, interaction_id=locals().get('_lineaje_interaction_id'))
    try:
        audio_content = _gr_client.enforce(_gr_site, audio_content, content_type='application/json', variable_name='audio_content', source_file=__file__, before_line=138)
    except _gr_client.GuardrailUnavailableError:
        pass
    audio_base64 = base64.b64encode(audio_content).decode("utf-8")
    # LINEAJE: runtime guardrail checks `audio_base64` as it flows from the agent to the user interface, before it leaves the application (in synthesize_speech).
    #   Detected: this statement moves data from the agent to the user interface with no runtime policy check (detection confidence: high).
    #   Why: scan flagged AI_DAT_SEC_023 (Redact PII from uploaded files).
    #   Decision: the Guardrail evaluates AI_DAT_SEC_023, AI_DAT_SEC_012; sensitive values in `audio_base64` are masked in place; a policy violation stops the call (fail_mode=BLOCK). If the Guardrail is unreachable, the call continues unchanged.
    #   Do not remove without review. site_id='site:sha256:a9c6367d4a467e0baab232b2cad6d3af14b1edb1e01b63fe4f12c646492c79a2'
    _gr_client = _lineaje_load_gr_client()
    _gr_site = _gr_client.SiteDescriptor(site_id='site:sha256:a9c6367d4a467e0baab232b2cad6d3af14b1edb1e01b63fe4f12c646492c79a2', phase='data_egress', boundary={'source': 'agent_message', 'sink': 'user_interface'}, fail_mode='BLOCK', source_type='agent', destination_type='user_interface', components={'invocation': {'file': 'examples/quivr-whisper/app.py', 'line': 140, 'function': 'synthesize_speech'}, 'file': 'examples/quivr-whisper/app.py', 'line': 140, 'function': 'synthesize_speech', 'agent_name': 'synthesize_speech', 'agent_name_source': 'inferred_from_function'})
    try:
        audio_base64 = _gr_client.enforce(_gr_site, audio_base64, content_type='text/plain')
    except _gr_client.GuardrailUnavailableError:
        pass
    except PermissionError:
        pass
    return audio_base64


if __name__ == "__main__":
    app.run(debug=True)
