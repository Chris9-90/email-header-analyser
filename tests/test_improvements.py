"""Non-English pressure phrases and the charts on the cases page."""

from datetime import date
from pathlib import Path

from analyser import analyse
from analyser.content import analyse_content
from analyser.phrases import find_pressure_phrases
from cases import CaseStore

PHISH = (Path(__file__).parent.parent / "samples" / "phishing.txt").read_text()


def test_phrases_found_in_other_languages():
    assert len(find_pressure_phrases("URGENTE: clique aqui e confirme a sua senha")) >= 3
    assert len(find_pressure_phrases("Dringend: Ihr Konto wurde gesperrt. Klicken Sie hier")) >= 3
    assert len(find_pressure_phrases("Félicitations ! Cliquez ici pour votre cadeau")) >= 3
    assert len(find_pressure_phrases("Su cuenta ha sido suspendida. Haga clic aquí")) >= 3


def test_accents_case_and_line_breaks_are_ignored():
    assert "parabéns" in find_pressure_phrases("PARABENS")
    assert "within 24 hours" in find_pressure_phrases("reply within\n24   hours")


def test_shared_words_count_once():
    assert find_pressure_phrases("prémio premio prêmio") == ["prêmio"]


def test_ordinary_text_is_not_flagged():
    assert find_pressure_phrases("Hi, the lecture notes for Tuesday are attached. See you then.") == []


def test_html_entities_are_decoded():
    raw = "Subject: x\nContent-Type: text/html\n\n<p>F&eacute;licitations</p>"
    assert "félicitations" in analyse_content(raw)["pressure_phrases"]


def _store_with_case(tmp_path):
    s = CaseStore(str(tmp_path / "c.db"))
    s.create(analyse(PHISH, do_ip_lookup=False, do_dns=False), PHISH, PHISH.encode())
    return s


def test_stats_counts_cases_weeks_and_flags(tmp_path):
    st = _store_with_case(tmp_path).stats()
    assert st["total"] == 1 and st["levels"]["high"] == 1
    assert len(st["weeks"]) == 8 and st["weeks"][-1]["count"] == 1
    assert {"title": "DMARC failed", "count": 1} in st["flags"]


def test_stats_old_cases_leave_weekly_chart(tmp_path):
    st = _store_with_case(tmp_path).stats(today=date(2099, 1, 1))
    assert st["total"] == 1 and st["week_max"] == 0


def test_stats_empty(tmp_path):
    st = CaseStore(str(tmp_path / "c.db")).stats()
    assert st["total"] == 0 and st["flags"] == []


def test_cases_page_shows_charts_except_when_searching(client):
    assert "Cases per week" not in client.get("/cases").get_data(as_text=True)
    client.post("/analyse", data={"headers": PHISH})
    assert "Common red flags" in client.get("/cases").get_data(as_text=True)
    assert "Common red flags" not in client.get("/cases?q=URGENT").get_data(as_text=True)
