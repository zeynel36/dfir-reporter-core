from dfir_reporter import memcheck


def test_evidence_bytes_skips_memory_images_and_swap(tmp_path) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "Security.evtx").write_bytes(b"x" * 1000)
    (tmp_path / "timeline.csv").write_bytes(b"y" * 500)
    (tmp_path / "memory.raw").write_bytes(b"z" * 9000)
    (tmp_path / "pagefile.sys").write_bytes(b"z" * 9000)
    (tmp_path / "Disk.E01").write_bytes(b"z" * 9000)
    assert memcheck.evidence_bytes(tmp_path) == 1500


def test_estimate_flags_risk_against_free_memory(tmp_path, monkeypatch) -> None:
    (tmp_path / "a.csv").write_bytes(b"x" * 1000)
    monkeypatch.setattr(memcheck, "available_memory", lambda: 10_000)
    est = memcheck.estimate(tmp_path)
    assert est.estimated_peak == 2500 and not est.risky
    monkeypatch.setattr(memcheck, "available_memory", lambda: 3000)
    assert memcheck.estimate(tmp_path).risky          # 2500 > 0.8 × 3000
    monkeypatch.setattr(memcheck, "available_memory", lambda: None)
    assert not memcheck.estimate(tmp_path).risky      # unknown: never block


def test_available_memory_is_read_on_this_machine() -> None:
    free = memcheck.available_memory()
    assert free is None or free > 0
