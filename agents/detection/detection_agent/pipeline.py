"""The lab's field mapping, on top of pySigma's ecs_windows."""
from secops_agent_core import mappings
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation, FieldMappingTransformation)

_SIGMA = mappings.sigma()
SYSMON = _SIGMA["registry_dataset"]
REGISTRY = _SIGMA["registry"]
FIELD_OVERRIDES = _SIGMA["field_overrides"]


def lab_items():
    items = []
    for cat, codes in REGISTRY.items():
        def ls(cat=cat):
            return LogsourceCondition(product="windows", category=cat)
        items.append(ProcessingItem(
            identifier=f"lab_{cat}_filter",
            transformation=AddConditionTransformation(
                {"data_stream.dataset": SYSMON,
                 "event.code": codes if len(codes) > 1 else codes[0]}),
            rule_conditions=[ls()]))
        items.append(ProcessingItem(
            identifier=f"lab_{cat}_fields",
            transformation=FieldMappingTransformation(
                dict(FIELD_OVERRIDES)),
            rule_conditions=[ls()]))
    return items


def lab_windows():
    lab = ProcessingPipeline(
        name="secops lab: Elastic Agent Windows integrations",
        priority=10, items=lab_items())
    return lab + ecs_windows()
