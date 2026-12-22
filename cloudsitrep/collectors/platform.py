from ..registry import collector
from ..util import days_until, join, paginate

ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                 "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]


@collector("opensearch_domains", "OpenSearch Domains", "stack", "opensearch",
           actions=["es:ListDomainNames", "es:DescribeDomains"])
def opensearch_domains(ctx):
    os_ = ctx.client("opensearch")
    names = [d["DomainName"] for d in os_.list_domain_names().get("DomainNames", [])]
    rows = []
    for i in range(0, len(names), 5):  # DescribeDomains takes up to 5 names
        batch = names[i:i + 5]
        for d in ctx.try_call(f"es:DescribeDomains {', '.join(batch)}", os_.describe_domains, DomainNames=batch,
                              default={}).get("DomainStatusList", []):
            cc = d.get("ClusterConfig", {})
            ep = d.get("DomainEndpointOptions", {})
            vpc = d.get("VPCOptions") or {}
            rows.append({
                "DomainName": d["DomainName"],
                "EngineVersion": d.get("EngineVersion"),
                "InstanceType": cc.get("InstanceType"),
                "InstanceCount": cc.get("InstanceCount"),
                "DedicatedMaster": cc.get("DedicatedMasterEnabled"),
                "ZoneAwareness": cc.get("ZoneAwarenessEnabled"),
                "VpcId": vpc.get("VPCId", "(public)"),
                "EncryptionAtRest": (d.get("EncryptionAtRestOptions") or {}).get("Enabled"),
                "NodeToNodeEncryption": (d.get("NodeToNodeEncryptionOptions") or {}).get("Enabled"),
                "EnforceHTTPS": ep.get("EnforceHTTPS"),
                "TLSPolicy": ep.get("TLSSecurityPolicy"),
                "FineGrainedAccessControl": (d.get("AdvancedSecurityOptions") or {}).get("Enabled"),
                "SAML": ((d.get("AdvancedSecurityOptions") or {}).get("SAMLOptions") or {}).get("Enabled"),
                "Endpoint": d.get("Endpoint") or join((d.get("Endpoints") or {}).values()),
                "SoftwareUpdate": "available" if (d.get("ServiceSoftwareOptions") or {}).get("UpdateAvailable")
                else (d.get("ServiceSoftwareOptions") or {}).get("UpdateStatus", ""),
                "SoftwareNewVersion": (d.get("ServiceSoftwareOptions") or {}).get("NewVersion", ""),
                "SoftwareAutoUpdateDate": (d.get("ServiceSoftwareOptions") or {}).get("AutomatedUpdateDate"),
                "_arn": d.get("ARN", ""),
            })
    return rows


@collector("eks_clusters", "EKS Clusters", "stack", "eks",
           actions=["eks:ListClusters", "eks:DescribeCluster", "eks:ListNodegroups"])
def eks_clusters(ctx):
    eks = ctx.client("eks")
    rows = []
    for name in paginate(eks, "list_clusters", "clusters"):
        c = ctx.try_call(f"eks:DescribeCluster {name}", eks.describe_cluster, name=name, default={}).get("cluster")
        if not c:           # noted; no row rather than one that reads as an unsupported version
            continue
        vpc = c.get("resourcesVpcConfig", {})
        logs = [t for lg in c.get("logging", {}).get("clusterLogging", []) if lg.get("enabled")
                for t in lg.get("types", [])]
        nodegroups = ctx.try_call(f"eks:ListNodegroups {name}",
                                  lambda: list(paginate(eks, "list_nodegroups", "nodegroups", clusterName=name)),
                                  default=[])
        rows.append({
            "ClusterName": name,
            "Version": c.get("version"),
            "PlatformVersion": c.get("platformVersion"),
            "Status": c.get("status"),
            "PublicEndpoint": vpc.get("endpointPublicAccess"),
            "PrivateEndpoint": vpc.get("endpointPrivateAccess"),
            "PublicAccessCidrs": join(vpc.get("publicAccessCidrs", [])),
            "SecretsEncryption": bool(c.get("encryptionConfig")),
            "ControlPlaneLogging": join(logs) or "none",
            "AuthMode": (c.get("accessConfig") or {}).get("authenticationMode", ""),
            "Nodegroups": join(nodegroups),
            "VpcId": vpc.get("vpcId"),
            "Endpoint": c.get("endpoint", ""),
            "CreatedAt": c.get("createdAt"),
            "_arn": c.get("arn", ""),
            "_tags": dict(c.get("tags") or {}),
        })
    return rows


@collector("acm_certificates", "ACM Certificates", "stack", "acm",
           actions=["acm:ListCertificates", "acm:DescribeCertificate"])
def acm_certificates(ctx):
    acm = ctx.client("acm")
    rows = []
    for s in paginate(acm, "list_certificates", "CertificateSummaryList",
                      Includes={"keyTypes": ACM_KEY_TYPES}):
        # Older summaries lack expiry/usage fields; fill from DescribeCertificate when missing.
        if "NotAfter" not in s:
            s = {**s, **ctx.try_call(f"acm:DescribeCertificate {s['CertificateArn']}", acm.describe_certificate,
                                     CertificateArn=s["CertificateArn"], default={}).get("Certificate", {})}
        rows.append({
            "DomainName": s.get("DomainName"),
            "Status": s.get("Status"),
            "Type": s.get("Type"),
            "InUse": s.get("InUse", bool(s.get("InUseBy"))),
            "NotAfter": s.get("NotAfter"),
            "DaysToExpiry": days_until(s.get("NotAfter")),
            "KeyAlgorithm": s.get("KeyAlgorithm"),
            "RenewalEligibility": s.get("RenewalEligibility"),
            "SubjectAltNames": join(s.get("SubjectAlternativeNameSummaries", s.get("SubjectAlternativeNames", []))),
            "CertificateArn": s["CertificateArn"],
        })
    return rows
