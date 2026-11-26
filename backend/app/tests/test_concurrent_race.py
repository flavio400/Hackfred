import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app import replay_harness as rh  # noqa: E402


FAKE_REQUEST = {
    "method": "POST",
    "url": "https://shop.example.test/redeem?code=ONE-TIME-42",
    "headers": {},
    "body": None,
}


def make_vulnerable_endpoint(widen_window_seconds: float = 0.05):
    state = {"count": 0}
    state_lock = threading.Lock()

    def _send_crafted_request(method, url, headers, body):
        with state_lock:
            observed = state["count"]
        time.sleep(widen_window_seconds)
        with state_lock:
            state["count"] = observed + 1
        if observed == 0:
            return {"ok": True, "status_code": 200, "body": "voucher applicato con successo", "headers": {}}
        return {"ok": True, "status_code": 409, "body": "voucher già consumato in precedenza", "headers": {}}

    return _send_crafted_request, state


def make_safe_endpoint():
    state = {"count": 0}
    section_lock = threading.Lock()

    def _send_crafted_request(method, url, headers, body):
        with section_lock:
            observed = state["count"]
            time.sleep(0.01)
            state["count"] = observed + 1
        if observed == 0:
            return {"ok": True, "status_code": 200, "body": "voucher applicato con successo", "headers": {}}
        return {"ok": True, "status_code": 409, "body": "voucher già consumato in precedenza", "headers": {}}

    return _send_crafted_request, state


SUCCESS_PATTERN = r"(?i)voucher applicato con successo"


def test_vulnerable_endpoint_shows_duplicate_success():
    fake_send, state = make_vulnerable_endpoint()
    rh.offensive.send_crafted_request = fake_send

    shot_responses = rh._fire_concurrent_shots(FAKE_REQUEST, count=5)

    assert len(shot_responses) == 5
    assert all(r["ok"] for r in shot_responses), "tutte le copie devono arrivare a destinazione nel test"

    passed, detail, matches = rh._evaluate_concurrent_duplicate_verification(
        SUCCESS_PATTERN, shot_responses
    )
    print(f"[vulnerabile] {detail}")
    assert matches >= 2, (
        f"attesi almeno 2 successi concorrenti su un endpoint TOCTOU non atomico, osservati {matches} - "
        f"se questo fallisce, _fire_concurrent_shots NON sta inviando concorrenza reale "
        f"(una coda seriale mascherata non potrebbe MAI produrre più di 1 successo su una risorsa "
        f"one-time, qualunque sia l'ordine)"
    )
    assert passed is True
    print("OK: endpoint vulnerabile -> doppio consumo rilevato (concorrenza reale confermata)")


def test_safe_endpoint_shows_single_success_only():
    fake_send, state = make_safe_endpoint()
    rh.offensive.send_crafted_request = fake_send

    shot_responses = rh._fire_concurrent_shots(FAKE_REQUEST, count=5)

    assert len(shot_responses) == 5
    assert all(r["ok"] for r in shot_responses)

    passed, detail, matches = rh._evaluate_concurrent_duplicate_verification(
        SUCCESS_PATTERN, shot_responses
    )
    print(f"[sicuro] {detail}")
    assert matches == 1, f"atteso ESATTAMENTE 1 successo su un endpoint atomico, osservati {matches}"
    assert passed is False
    print("OK: endpoint sicuro (sezione critica atomica) -> nessun doppio consumo, verifica fallita correttamente")


def test_total_transport_failure_returns_all_not_ok():
    def _always_fails(method, url, headers, body):
        return {"ok": False, "error": "connection refused (simulato)"}

    rh.offensive.send_crafted_request = _always_fails
    shot_responses = rh._fire_concurrent_shots(FAKE_REQUEST, count=3)

    assert len(shot_responses) == 3
    assert all(not r["ok"] for r in shot_responses)

    passed, detail, matches = rh._evaluate_concurrent_duplicate_verification(
        SUCCESS_PATTERN, shot_responses
    )
    assert matches == 0
    assert passed is False
    print("OK: fallimento di trasporto totale -> 0 successi, verifica fallita (nessun doppio consumo osservabile)")


def test_exception_in_single_shot_is_contained_not_propagated():
    call_count = {"n": 0}
    lock = threading.Lock()

    def _flaky(method, url, headers, body):
        with lock:
            call_count["n"] += 1
            n = call_count["n"]
        if n == 2:
            raise RuntimeError("boom - errore simulato in un singolo thread")
        return {"ok": True, "status_code": 200, "body": "voucher applicato con successo", "headers": {}}

    rh.offensive.send_crafted_request = _flaky
    shot_responses = rh._fire_concurrent_shots(FAKE_REQUEST, count=4)

    assert len(shot_responses) == 4, "l'eccezione in UN thread non deve far perdere gli altri risultati"
    failed = [r for r in shot_responses if not r["ok"]]
    assert len(failed) == 1
    assert "boom" in failed[0]["error"]
    print("OK: un'eccezione in un thread della raffica resta contenuta, non propaga e non perde gli altri shot")


def main() -> int:
    test_vulnerable_endpoint_shows_duplicate_success()
    test_safe_endpoint_shows_single_success_only()
    test_total_transport_failure_returns_all_not_ok()
    test_exception_in_single_shot_is_contained_not_propagated()
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
    print("TUTTI I CRITERI DI ACCETTAZIONE VERIFICATI (motore a raffica concorrente, design B2)")
