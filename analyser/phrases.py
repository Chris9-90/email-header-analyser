"""Pressure, urgency and lure phrases typical of phishing, by language.

Matching ignores case and accents, because scam emails often drop them ("premio" for "prémio").
"""

import re
import unicodedata

PRESSURE_PHRASES = {
    "English": [
        "urgent", "immediately", "within 24 hours", "within 48 hours", "suspended", "will be closed",
        "will be blocked", "verify your", "confirm your", "update your", "unusual activity",
        "unauthorised", "unauthorized", "final notice", "action required", "click here", "login",
        "log in", "password", "pin", "otp", "security alert", "limited time", "you have won", "refund",
        # Lures seen in real phishing/scam collections
        "free spins", "bonus", "claim", "withdraw", "reward", "prize", "winner", "congratulations",
        "bitcoin", "crypto", "wallet", "overdue", "unpaid", "payment failed", "gift card", "expire",
        "expired", "deactivated", "locked", "last chance", "act now",
    ],
    "Portuguese": [
        "urgente", "imediatamente", "suspensa", "suspenso", "bloqueada", "bloqueado", "verifique",
        "confirme", "atualize", "clique aqui", "senha", "expiram", "expira hoje", "resgate",
        "resgatar", "prêmio", "prémio", "você ganhou", "parabéns", "último aviso", "nas próximas 24 horas",
    ],
    "Spanish": [
        "inmediatamente", "suspendida", "suspendido", "actualice", "haga clic aquí", "contraseña",
        "ha ganado", "felicidades", "último aviso", "en 24 horas", "su cuenta ha sido",
    ],
    "French": [
        "immédiatement", "suspendu", "suspendue", "sera bloqué", "vérifiez", "confirmez",
        "mettez à jour", "cliquez ici", "mot de passe", "vous avez gagné", "félicitations",
        "dernier avis", "dans les 24 heures", "remboursement", "cadeau",
    ],
    "German": [
        "dringend", "sofort", "gesperrt", "innerhalb von 24 stunden", "bestätigen sie",
        "verifizieren", "aktualisieren sie", "klicken sie hier", "passwort", "gewonnen",
        "glückwunsch", "letzte mahnung", "gutschein", "läuft ab", "rückerstattung",
    ],
}


def _fold(text):
    """Lower-case, strip accents and collapse all whitespace (including line breaks) to one space."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return " ".join("".join(c for c in decomposed if not unicodedata.combining(c)).split())


def _compile():
    patterns = {}
    for phrases in PRESSURE_PHRASES.values():
        for phrase in phrases:
            key = _fold(phrase)
            # A phrase shared by two languages (or two spellings) is only counted once
            patterns.setdefault(key, (phrase, re.compile(rf"\b{re.escape(key)}\b")))
    return list(patterns.values())


_PATTERNS = _compile()


def find_pressure_phrases(text):
    folded = _fold(text)
    return [phrase for phrase, pattern in _PATTERNS if pattern.search(folded)]
