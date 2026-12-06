"""Cloud collectors (brief §9.1) — AWS, Azure, GCP. Same
Collector interface, canonical-JSON normalisation, §6.4 scoring
(0.0.0.0/0 on a sensitive port = Critical).

Read-only by construction: the SDKs only ever call
Describe*/Get*/List* — a test greps this file for any mutating
SDK call (the NetBox read-only test pattern). No ambient
credentials are ever read: explicit credentials are passed to
the SDK constructors (AWS/Azure), and GCP uses a 0600 temp file
for the service-account JSON, deleted after, following the
Prowler pattern in scanner/prowler_runner.py (ambient cloud
credentials stripped from the child environment first). A
missing or malformed credential is a "credential missing"
failure — never a silent audit of the wrong account.

Resources are keyed by cloud resource id, never name alone.
WAFv2 is REGIONAL scope only in v1 (CLOUDFRONT scope lives in
us-east-1 and needs a second client — recorded gap).
"""
from __future__ import annotations

import json
import os
import stat
import tempfile

from ..collectors import CollectError, CollectResult, register_collector
from ._base import canonical_json_str

# The SDK imports are LAZY (inside the factory methods) so this
# module imports without boto3 / azure / google-cloud installed.


def _parse_json_secret(credential: dict, what: str):
    """The credential secret as a JSON object, or (None, reason)."""
    secret = (credential.get("secret") or "").strip()
    if not secret:
        return None, f"{what} credential missing — no secret stored"
    try:
        obj = json.loads(secret)
    except ValueError:
        return None, (f"{what} credential is not valid JSON — "
                      "store the credential JSON as documented")
    if not isinstance(obj, dict):
        return None, f"{what} credential JSON is not an object"
    return obj, None


def _require(obj: dict, key: str, what: str):
    value = obj.get(key)
    if value is None or str(value).strip() == "":
        return None, f"{what} credential is missing the '{key}' field"
    return str(value).strip(), None


# ---------------------------------------------------------------------------
# AWS
# ---------------------------------------------------------------------------

class _AwsClients:
    """The real boto3 clients, behind one uniform interface the
    fake in the tests implements identically."""

    def __init__(self, access_key_id: str, secret_access_key: str, region: str):
        import boto3
        self._ec2 = boto3.client(
            "ec2", aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key, region_name=region)
        self._wafv2 = boto3.client(
            "wafv2", aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key, region_name=region)

    def vpcs(self):
        return self._ec2.describe_vpcs().get("Vpcs", [])

    def subnets(self):
        return self._ec2.describe_subnets().get("Subnets", [])

    def route_tables(self):
        return self._ec2.describe_route_tables().get("RouteTables", [])

    def security_groups(self):
        return self._ec2.describe_security_groups().get("SecurityGroups", [])

    def network_acls(self):
        return self._ec2.describe_network_acls().get("NetworkAcls", [])

    def vpc_endpoints(self):
        return self._ec2.describe_vpc_endpoints().get("VpcEndpoints", [])

    def transit_gateways(self):
        return self._ec2.describe_transit_gateways().get("TransitGateways", [])

    def wafv2_web_acls(self):
        acls = self._wafv2.list_web_acls(Scope="REGIONAL").get("WebACLs", [])
        out = []
        for acl in acls:
            full = self._wafv2.get_web_acl(
                Name=acl["Name"], Id=acl["Id"], Scope="REGIONAL")
            out.append(full.get("WebACL"))
        return out


class AwsVpcCollector:
    family = "aws_vpc"
    label = "AWS VPC"
    transport = "api"

    def __init__(self, clients_factory=None):
        # clients_factory(access_key_id, secret_access_key, region)
        # -> an object with the _AwsClients interface. Tests inject
        # a fake; production builds the real boto3 clients.
        self._clients_factory = clients_factory

    def collect(self, device, credential: dict, timeout: int = 30):
        obj, err = _parse_json_secret(credential, "AWS")
        if err:
            return CollectError(reason=err)
        access_key, err = _require(obj, "access_key_id", "AWS")
        if err:
            return CollectError(reason=err)
        secret_key, err = _require(obj, "secret_access_key", "AWS")
        if err:
            return CollectError(reason=err)
        region = (obj.get("region") or (credential.get("scope") or "")).strip()
        if not region:
            return CollectError(
                reason="AWS credential is missing the 'region' field "
                       "(or a region scope)")
        try:
            factory = self._clients_factory or _AwsClients
            clients = factory(access_key, secret_key, region)
            blob = {
                "region": region,
                "vpcs": clients.vpcs(),
                "subnets": clients.subnets(),
                "route_tables": clients.route_tables(),
                "security_groups": clients.security_groups(),
                "network_acls": clients.network_acls(),
                "vpc_endpoints": clients.vpc_endpoints(),
                "transit_gateways": clients.transit_gateways(),
                "wafv2_web_acls": clients.wafv2_web_acls(),
            }
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return CollectError(
                reason=f"AWS collection failed: {type(exc).__name__}: "
                       f"{str(exc)[:200]}")
        return CollectResult(raw=canonical_json_str(blob))


register_collector(AwsVpcCollector())


# ---------------------------------------------------------------------------
# Azure
# ---------------------------------------------------------------------------

class _AzureClients:
    """The real Azure SDK client, behind the same uniform
    interface."""

    def __init__(self, tenant_id: str, client_id: str, client_secret: str,
                 subscription_id: str):
        from azure.identity import ClientSecretCredential
        from azure.mgmt.network import NetworkManagementClient
        credential = ClientSecretCredential(
            tenant_id=tenant_id, client_id=client_id,
            client_secret=client_secret)
        self._net = NetworkManagementClient(credential, subscription_id)

    @staticmethod
    def _as_dict(items):
        return [item.as_dict() if hasattr(item, "as_dict") else item
                for item in items]

    def virtual_networks(self):
        return self._as_dict(self._net.virtual_networks.list_all())

    def network_security_groups(self):
        return self._as_dict(self._net.network_security_groups.list_all())

    def route_tables(self):
        return self._as_dict(self._net.route_tables.list_all())

    def azure_firewalls(self):
        return self._as_dict(self._net.azure_firewalls.list_all())

    def application_gateways(self):
        return self._as_dict(self._net.application_gateways.list_all())


class AzureVnetCollector:
    family = "azure_vnet"
    label = "Azure VNet"
    transport = "api"

    def __init__(self, clients_factory=None):
        self._clients_factory = clients_factory

    def collect(self, device, credential: dict, timeout: int = 30):
        obj, err = _parse_json_secret(credential, "Azure")
        if err:
            return CollectError(reason=err)
        tenant, err = _require(obj, "tenant_id", "Azure")
        if err:
            return CollectError(reason=err)
        client_id, err = _require(obj, "client_id", "Azure")
        if err:
            return CollectError(reason=err)
        client_secret, err = _require(obj, "client_secret", "Azure")
        if err:
            return CollectError(reason=err)
        subscription = (obj.get("subscription_id")
                        or (credential.get("scope") or "")).strip()
        if not subscription:
            return CollectError(
                reason="Azure credential is missing the "
                       "'subscription_id' field (or a subscription scope)")
        try:
            factory = self._clients_factory or _AzureClients
            clients = factory(tenant, client_id, client_secret, subscription)
            blob = {
                "subscription_id": subscription,
                "virtual_networks": clients.virtual_networks(),
                "network_security_groups": clients.network_security_groups(),
                "route_tables": clients.route_tables(),
                "azure_firewalls": clients.azure_firewalls(),
                "application_gateways": clients.application_gateways(),
            }
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return CollectError(
                reason=f"Azure collection failed: {type(exc).__name__}: "
                       f"{str(exc)[:200]}")
        return CollectResult(raw=canonical_json_str(blob))


register_collector(AzureVnetCollector())


# ---------------------------------------------------------------------------
# GCP
# ---------------------------------------------------------------------------

class _GcpClients:
    """The real GCP compute clients, behind the same uniform
    interface. The service-account JSON is written to a 0600 temp
    file, GOOGLE_APPLICATION_CREDENTIALS pointed at it, and the
    file removed afterwards (Prowler pattern) — the ambient
    credential is saved and restored around the call."""

    def __init__(self, service_account_json: dict, project_id: str):
        import google.cloud.compute_v1 as compute
        self._project = project_id
        fd, path = tempfile.mkstemp(prefix="mosnic-gcp-", suffix=".json")
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as fh:
            json.dump(service_account_json, fh)
        self._tmp_path = path
        self._saved_env = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = path
        try:
            self._networks = compute.NetworksClient()
            self._subnetworks = compute.SubnetworksClient()
            self._firewalls = compute.FirewallsClient()
            self._routes = compute.RoutesClient()
            self._routers = compute.RoutersClient()
            self._security_policies = compute.SecurityPoliciesClient()
        except Exception:
            self.close()
            raise

    def close(self):
        if self._saved_env is None:
            os.environ.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
        else:
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = self._saved_env
        try:
            os.unlink(self._tmp_path)
        except OSError:
            pass

    @staticmethod
    def _flatten_aggregated(pages):
        out = []
        for _scope, scoped in pages.items():
            out.extend(getattr(scoped, "subnetworks", None)
                       or getattr(scoped, "routers", None) or [])
        return out

    @staticmethod
    def _to_dict(items):
        out = []
        for item in items:
            if hasattr(item, "to_json"):
                out.append(json.loads(item.to_json()))
            elif isinstance(item, dict):
                out.append(item)
            else:
                out.append(str(item))
        return out

    def networks(self):
        return self._to_dict(self._networks.list(project=self._project))

    def subnetworks(self):
        return self._to_dict(self._flatten_aggregated(
            self._subnetworks.aggregated_list(project=self._project)))

    def firewalls(self):
        return self._to_dict(self._firewalls.list(project=self._project))

    def routes(self):
        return self._to_dict(self._routes.list(project=self._project))

    def routers(self):
        return self._to_dict(self._flatten_aggregated(
            self._routers.aggregated_list(project=self._project)))

    def security_policies(self):
        return self._to_dict(
            self._security_policies.list(project=self._project))


class GcpVpcCollector:
    family = "gcp_vpc"
    label = "GCP VPC"
    transport = "api"

    def __init__(self, clients_factory=None):
        self._clients_factory = clients_factory

    def collect(self, device, credential: dict, timeout: int = 30):
        obj, err = _parse_json_secret(credential, "GCP")
        if err:
            return CollectError(reason=err)
        project = (obj.get("project_id")
                   or (credential.get("scope") or "")).strip()
        if not project:
            return CollectError(
                reason="GCP credential is missing the 'project_id' "
                       "field (or a project scope)")
        clients = None
        try:
            factory = self._clients_factory or _GcpClients
            clients = factory(obj, project)
            blob = {
                "project": project,
                "networks": clients.networks(),
                "subnetworks": clients.subnetworks(),
                "firewalls": clients.firewalls(),
                "routes": clients.routes(),
                "routers": clients.routers(),
                "security_policies": clients.security_policies(),
            }
        except Exception as exc:  # noqa: BLE001 — no-raise contract
            return CollectError(
                reason=f"GCP collection failed: {type(exc).__name__}: "
                       f"{str(exc)[:200]}")
        finally:
            if clients is not None:
                close = getattr(clients, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:
                        pass
        return CollectResult(raw=canonical_json_str(blob))


register_collector(GcpVpcCollector())
