"""Glossary: plain-English meanings of every term the tool prints.

The user ordered this into the tool itself: the README alone is not
enough — anyone reading `--help` or a report must be able to learn
what each number means without leaving the tool. Every term below
appears in `apo --help` (see apo/cli.py) and in the glossary section
of the HTML report (see apo/report.py and apo/kev.py).
"""

GLOSSARY = {
    "probability": (
        "The chance (0 to 1) that an attacker can actually walk a step or "
        "a whole path. 1.0000 means certain in the model; 0.8000 means an "
        "80% chance. For exploit steps it comes from EPSS (measured, "
        "FIRST.org); for other steps it is a documented judgement "
        "(see apo/probability.py). Written in full everywhere — never a "
        "bare 'p'."
    ),
    "connection score": (
        "How much attacker-to-crown-jewel connection flows through the "
        "graph, in route-capacity units (max-flow with edge capacity = "
        "traversal probability). Higher means more redundant routes to "
        "the crown jewels. It is a proxy, not the true reachability "
        "probability — the true value is #P-complete to compute exactly, "
        "so v0.3/v0.4 measure it instead (estimate + 99% CI + bounds)."
    ),
    "fix cost": (
        "Relative effort of one fix, on a 1-10 scale. 1 = trivial "
        "(remove an account from a group, remove an ACE). 2 = small "
        "(patch one CVE, remove one permission). 3 = moderate (clean up "
        "standing sessions, replace a role). 8 = big project (roll out "
        "phishing-resistant MFA to everyone). Costs are analyst "
        "judgements, listed in apo/graph.py; input files may override "
        "them per edge."
    ),
    "drop": (
        "How much the connection score falls when one edge is fixed: "
        "connection before minus connection after. A drop of 1.000 means "
        "fixing that one edge removes one full unit of connection. "
        "Choke points are ranked by drop."
    ),
    "choke point": (
        "An edge that carries a lot of connection: fixing it removes the "
        "most attacker-to-target connection. Ranked by drop; the "
        "'sparsest choke' ranks by drop per unit fix cost (most "
        "connection removed per unit of budget)."
    ),
    "crown jewel": (
        "The asset the attacker wants: Domain Admins, a cloud-admin role, "
        "a database, a cluster-admin. The analysis measures connection "
        "from the attacker (start) to each crown jewel (target)."
    ),
    "99% CI": (
        "99% confidence interval around the Monte Carlo reachability "
        "estimate. The exact value sits inside the interval on about 99 "
        "of 100 runs by construction — so about 1 run in 100 misses. "
        "Wider intervals are more honest, not less accurate."
    ),
    "N (samples)": (
        "How many Monte Carlo samples were drawn for the reachability "
        "estimate of one crown jewel. The tool needs about 64,000 samples to "
        "reach a 0.02-wide 99% CI. Same seed, same numbers."
    ),
    "KEV urgency": (
        "The CISA Known Exploited Vulnerabilities due date for a CVE in "
        "the path. 'Overdue' means the US federal deadline to fix it has "
        "already passed — attackers are known to exploit it in the wild."
    ),
    "EPSS": (
        "Exploit Prediction Scoring System (FIRST.org): the measured "
        "probability that a CVE is exploited in the next 30 days, from "
        "0.000 to 1.000. The only measured likelihood in this tool; "
        "everything else is a documented judgement."
    ),
    "KEV": (
        "CISA Known Exploited Vulnerabilities catalog: CVEs confirmed "
        "exploited in the wild, each with a fix due date. P1 means 'in "
        "KEV — fix now'."
    ),
    "SSVC": (
        "Stakeholder-Specific Vulnerability Categorization (CISA): a "
        "decision tree that turns four decision points (exploitation, "
        "automatable, technical impact, mission prevalence) into Act / "
        "Attend / Track* / Track. The audit trail records every decision "
        "with a SHA-256 snapshot hash so it can be proven unedited."
    ),
    "aggressive mode": (
        "`apo aggressive <target>`: one command that runs everything the "
        "tool can do — scan, audit, enrich, SSVC, analyze, benchmark — "
        "skipping nothing, then prints the terminal summary and the "
        "localhost link to the PDF report. The main flow for a full run."
    ),
    "localhost link": (
        "After every command the tool starts a tiny web server on "
        "127.0.0.1 (your own computer only, nobody else can reach it) "
        "and prints a link like http://127.0.0.1:PORT/report.pdf. "
        "Clicking it opens the report in your default browser "
        "(Firefox, Chrome, Brave — whichever you use). Ctrl+C stops "
        "the server."
    ),
}


def glossary_text() -> str:
    """The glossary as plain text for --help."""
    lines = ["GLOSSARY — what the numbers mean", ""]
    for term, meaning in GLOSSARY.items():
        lines.append(f"  {term}: {meaning}")
    return "\n".join(lines)


def glossary_html() -> str:
    """The glossary as an HTML section for reports."""
    import html

    rows = ["<h2>Glossary — what the numbers mean</h2>\n<dl>\n"]
    for term, meaning in GLOSSARY.items():
        rows.append(f"<dt><strong>{html.escape(term)}</strong></dt>"
                    f"<dd>{html.escape(meaning)}</dd>\n")
    rows.append("</dl>\n")
    return "".join(rows)
