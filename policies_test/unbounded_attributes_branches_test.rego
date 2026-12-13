package after_resolution

import future.keywords

# Fork-only tests (mel-con). They cover the branches of unbounded_attributes.rego
# that upstream's unbounded_attributes_test.rego does not reach: the
# registry-level rule, the event/metric/entity/attribute_group collectors, and
# the signal-level annotation path of is_unbounded.

unbounded_registry_attr := {
    "key": "test.body",
    "type": "string",
    "brief": "Body.",
    "annotations": {"value": {"unbounded_size": true}},
}

test_fails_when_registry_attribute_itself_required if {
    findings := deny with input as {"registry": {"attributes": [
        object.union(unbounded_registry_attr, {"requirement_level": "required"}),
    ]}}
    count(findings) == 1
    some f in findings
    f.id == "unbounded_attribute_required"
    f.context == {"attribute_key": "test.body"}
}

test_fails_on_every_signal_type if {
    required_ref := [{"key": "test.body", "requirement_level": "required"}]
    findings := deny with input as {"registry": {
        "attributes": [unbounded_registry_attr],
        "events": [{"name": "test.event", "brief": "E.", "attributes": required_ref}],
        "metrics": [{"name": "test.metric", "brief": "M.", "attributes": required_ref}],
        "entities": [{"type": "test.entity", "brief": "En.", "attributes": required_ref}],
        "attribute_groups": [{"id": "test.group", "brief": "G.", "attributes": required_ref}],
    }}
    count(findings) == 4
    {f.context.signal_type | some f in findings} == {"event", "metric", "entity", "attribute_group"}
}

test_fails_when_annotation_only_on_signal_attribute if {
    # The registry copy is bounded; the signal-level copy carries the annotation.
    count(deny) == 1 with input as {"registry": {
        "attributes": [{"key": "test.body", "type": "string", "brief": "Body."}],
        "spans": [{
            "type": "test.span",
            "brief": "S.",
            "attributes": [{
                "key": "test.body",
                "requirement_level": "required",
                "annotations": {"value": {"unbounded_size": true}},
            }],
        }],
    }}
}

test_passes_when_required_attribute_is_bounded if {
    count(deny) == 0 with input as {"registry": {
        "attributes": [
            {"key": "test.id", "type": "string", "brief": "Id.", "requirement_level": "required"},
            {"key": "test.flag", "type": "string", "brief": "F.", "annotations": {"value": {"unbounded_size": false}}},
        ],
        "metrics": [{"name": "test.metric", "brief": "M.", "attributes": [
            {"key": "test.id", "requirement_level": "required"},
            {"key": "test.flag", "requirement_level": "required"},
        ]}],
    }}
}

test_passes_when_unbounded_attribute_recommended_on_every_signal_type if {
    recommended_ref := [{"key": "test.body", "requirement_level": "recommended"}]
    count(deny) == 0 with input as {"registry": {
        "attributes": [unbounded_registry_attr],
        "events": [{"name": "test.event", "brief": "E.", "attributes": recommended_ref}],
        "metrics": [{"name": "test.metric", "brief": "M.", "attributes": recommended_ref}],
        "entities": [{"type": "test.entity", "brief": "En.", "attributes": recommended_ref}],
        "attribute_groups": [{"id": "test.group", "brief": "G.", "attributes": recommended_ref}],
    }}
}
