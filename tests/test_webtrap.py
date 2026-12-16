"""Testes automatizados do WebTrap.

Executar a partir da raiz do repositório, com o venv ativo:
    python3 -m pytest -q tests
"""

import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "testing"))

# app.py lê argumentos da linha de comando na importação
sys.argv = ["app.py"]
import app as webtrap  # noqa: E402
import honeypot.logger as logger  # noqa: E402
import detection_rate  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(logger, "LOG_FILE", str(tmp_path / "requests.ndjson"))
    monkeypatch.setattr(logger, "TRACKER_FILE", str(tmp_path / "tracker.ndjson"))
    logger.threat_tracker.clear()
    webtrap.app.config["TESTING"] = True
    return webtrap.app.test_client()


def last_log(tmp_path):
    lines = (tmp_path / "requests.ndjson").read_text().splitlines()
    return json.loads(lines[-1])


@pytest.mark.parametrize("query", ["q=notebook", "q=camisa+azul", "q=receita+de+bolo"])
def test_busca_benigna(client, tmp_path, query):
    r = client.get(f"/search?{query}")
    assert r.status_code == 200
    assert last_log(tmp_path)["decision"] == "normal"


@pytest.mark.parametrize("query, tipo", [
    ("q=1%27+UNION+SELECT+username,password+FROM+users--", "sqli"),
    ("q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", "xss"),
    ("q=../../../../etc/passwd", "lfi"),
    ("q=1;cat+/etc/passwd", None),
])
def test_ataques_conhecidos_sao_detectados(client, tmp_path, query, tipo):
    client.get(f"/search?{query}")
    entry = last_log(tmp_path)
    assert entry["prediction"] not in ("Valid", 0)
    if tipo:
        assert entry["attack_type"] == tipo


def test_dechunked_aceita_extensoes():
    corpo = b"username=a&pass=b"
    raw = b"%x;comentario\r\n" % len(corpo) + corpo + b"\r\n0;fim\r\n\r\n"
    stream = webtrap.TolerantDechunkedInput(io.BytesIO(raw))
    assert stream.read() == corpo


def test_dechunked_rejeita_tamanho_invalido():
    stream = webtrap.TolerantDechunkedInput(io.BytesIO(b"ZZ\r\nabc\r\n0\r\n\r\n"))
    with pytest.raises(OSError):
        stream.read()


def test_corpo_ilegivel_nao_derruba():
    class Req:
        environ = {}

        def get_data(self, as_text=False):
            raise OSError("Invalid chunk header")

    req = Req()
    assert logger.safe_body(req) == ""
    assert req.environ["webtrap.body_error"] == "Invalid chunk header"


def test_detection_rate(tmp_path, capsys):
    log = tmp_path / "requests.ndjson"
    linhas = [
        {"method": "GET", "path": "/search", "query": "q=1", "body": "", "prediction": "Valid"},
        {"method": "GET", "path": "/search", "query": "", "body": "", "prediction": "Valid"},
        {"method": "GET", "path": "/search", "query": "q=1'--", "body": "", "prediction": "Anomalous", "attack_type": "sqli"},
        {"method": "GET", "path": "/search", "query": "q=<b>", "body": "", "prediction": "Valid"},
        {"method": "POST", "path": "/login", "query": "", "body": "username='or 1=1", "prediction": 1, "attack_type": "sqli"},
        {"method": "GET", "path": "/", "query": "", "body": "", "prediction": "null"},
    ]
    log.write_text("\n".join(json.dumps(l) for l in linhas))
    assert detection_rate.main(["--log", str(log), "--baseline", "q=1", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["consideradas"] == 3
    assert out["maliciosas"] == 2
    assert out["taxa_deteccao"] == pytest.approx(0.6667, abs=1e-4)
