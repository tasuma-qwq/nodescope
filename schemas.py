from pydantic import BaseModel, Field
from typing import Dict, Any, List


class StartRequest(BaseModel):
    yaml_content: str = Field(max_length=5_000_000)
    config: Dict[str, Any] = Field(default_factory=dict)


class SubscriptionUrlRequest(BaseModel):
    subscription_url: str = Field(min_length=8, max_length=4096)
    config: Dict[str, Any] = Field(default_factory=dict)


class CurrentSubscriptionRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)


class CheckMyIpRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)


class UpdateNodeRequest(BaseModel):
    name: str = Field(min_length=1, max_length=512)


class ExportRequest(BaseModel):
    node_ids: List[int] = Field(max_length=10_000)


class RecheckRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)


class ClaudeIpCheckRequest(BaseModel):
    ip: str = Field(min_length=3, max_length=64)
    blocked_cidrs: List[str] = Field(default_factory=list, max_length=1_000)


class ClaudeAuditNodesRequest(BaseModel):
    node_ids: List[int] = Field(default_factory=list, max_length=10_000)
    blocked_cidrs: List[str] = Field(default_factory=list, max_length=1_000)
