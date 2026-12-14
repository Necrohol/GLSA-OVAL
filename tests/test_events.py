import json
import os
import subprocess

from glsa_parser.events import defectdojo, parse_results

from test_oval import build, evaluate, fixed, oscap


@oscap
def test_results_become_events(tmp_path):
    out = build(tmp_path, fixed("app-misc/foo", "2"), fixed("app-misc/bar", "2"))
    evaluate(tmp_path, out, ("app-misc/foo", "1"))
    results = tmp_path / "results.xml"
    subprocess.run(
        ["oscap", "oval", "eval", "--results", str(results), str(out)],
        env={**os.environ, "OSCAP_PROBE_ROOT": str(tmp_path / "root")},
        check=True, capture_output=True,
    )
    records = parse_results(str(results))
    assert [(r["glsa_id"], r["installed"]) for r in records] == [("209901-01", ["foo-1"])]
    finding = defectdojo(records)["findings"][0]
    assert finding["severity"] == "Medium"
    json.dumps(finding)
