"""The actions a summary may recommend.

The language model picks from this list instead of writing its own advice, so text planted in a log
cannot turn into an instruction for the analyst.
"""

from collections.abc import Iterable

ACTIONS = {
    "confirm_with_owner": "Ask the account owner or an administrator if the activity was planned.",
    "check_program": "Check the origin, signature and hash of the programs involved.",
    "read_script": "Decode the command or script and read what it does.",
    "preserve_evidence": "Save the logs and a memory image before changing the computer.",
    "isolate_computer": "Isolate the computer from the network if the activity is confirmed.",
    "reset_passwords": "Reset the passwords of accounts that were used on the computer.",
    "review_account": "Review the account's recent logons, group memberships and changes.",
    "remove_persistence": "Find and remove added services, tasks and autostart entries.",
    "check_other_computers": "Look for the same programs, accounts and addresses elsewhere.",
    "check_network": "Review the computer's network connections for downloads and outgoing data.",
    "restore_logging": "Check that logging and security tools still work.",
    "check_backups": "Check that backups and recovery options are intact.",
}

# The template's choice for each tactic.
_FOR_TACTIC = {
    "execution": "read_script",
    "persistence": "remove_persistence",
    "privilege-escalation": "review_account",
    "defense-evasion": "restore_logging",
    "credential-access": "reset_passwords",
    "discovery": "review_account",
    "lateral-movement": "check_other_computers",
    "command-and-control": "check_network",
    "impact": "check_backups",
}


def actions_for(tactics: Iterable[str]) -> list[str]:
    """Names of fitting actions, without a language model."""
    chosen = ["confirm_with_owner", *(_FOR_TACTIC.get(t, "check_program") for t in tactics)]
    return list(dict.fromkeys(chosen))[:5]
