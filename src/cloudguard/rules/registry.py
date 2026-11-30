
from cloudguard.rules.base import Rule

RULE_REGISTRY: dict[str, type[Rule]] = {}


def register_rule(rule_class: type[Rule]) -> type[Rule]:
    """
    Register a security rule using its rule_id.
    """

    if not issubclass(rule_class, Rule):
        raise TypeError("Registered rules must inherit from Rule")

    rule_id = getattr(rule_class, "rule_id", None)

    if not rule_id:
        raise ValueError("Every rule must define a rule_id")

    if rule_id in RULE_REGISTRY:
        raise ValueError(f"Duplicate rule ID: {rule_id}")

    RULE_REGISTRY[rule_id] = rule_class

    return rule_class


def get_rule(rule_id: str) -> type[Rule]:
    """
    Retrieve a registered rule by ID.
    """

    if rule_id not in RULE_REGISTRY:
        raise KeyError(f"Rule not found: {rule_id}")

    return RULE_REGISTRY[rule_id]


def get_all_rules() -> list[type[Rule]]:
    """
    Return all registered rule classes.
    """

    return list(RULE_REGISTRY.values())
