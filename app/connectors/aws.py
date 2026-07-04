"""AWS connector — real checks via boto3 (read-only IAM role, cross-account).

Recommended setup: customer creates an IAM role with the SecurityAudit managed
policy and a trust policy allowing AegisGrid's account with an ExternalId.
We assume that role per-scan; no long-lived customer keys are stored.
"""
import boto3
from .base import BaseConnector, register_check, CheckResult


class AWSConnector(BaseConnector):
    provider = "aws"

    def session(self):
        sts = boto3.client("sts")
        resp = sts.assume_role(
            RoleArn=self.config["role_arn"],
            RoleSessionName="aegisgrid-scan",
            ExternalId=self.config["external_id"],
        )
        c = resp["Credentials"]
        return boto3.Session(
            aws_access_key_id=c["AccessKeyId"],
            aws_secret_access_key=c["SecretAccessKey"],
            aws_session_token=c["SessionToken"],
            region_name=self.config.get("region", "ap-south-1"),
        )


@register_check("aws", "IN-01")
def rds_encryption_at_rest(conn: AWSConnector) -> CheckResult:
    """All RDS instances must have StorageEncrypted = true."""
    rds = conn.session().client("rds")
    dbs = rds.describe_db_instances()["DBInstances"]
    bad = [d["DBInstanceIdentifier"] for d in dbs if not d.get("StorageEncrypted")]
    evidence = {"total": len(dbs), "unencrypted": bad}
    if bad:
        return ("fail", f"{len(bad)} RDS instance(s) not encrypted at rest: {', '.join(bad)}", evidence)
    return ("pass", f"All {len(dbs)} RDS instances encrypted at rest", evidence)


@register_check("aws", "IN-02")
def no_ssh_open_to_world(conn: AWSConnector) -> CheckResult:
    """No security group may allow 0.0.0.0/0 ingress on port 22."""
    ec2 = conn.session().client("ec2")
    offenders = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        for perm in sg.get("IpPermissions", []):
            covers_22 = (perm.get("FromPort") or 0) <= 22 <= (perm.get("ToPort") or 65535) \
                        or perm.get("IpProtocol") == "-1"
            if covers_22 and any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])):
                offenders.append(sg["GroupId"])
    evidence = {"offending_security_groups": offenders}
    if offenders:
        return ("fail", f"{len(offenders)} security group(s) allow 0.0.0.0/0 on :22", evidence)
    return ("pass", "No security groups expose SSH to the internet", evidence)


@register_check("aws", "IN-03")
def backups_enabled(conn: AWSConnector) -> CheckResult:
    """RDS automated backups with retention >= 30 days."""
    rds = conn.session().client("rds")
    dbs = rds.describe_db_instances()["DBInstances"]
    weak = [d["DBInstanceIdentifier"] for d in dbs if d.get("BackupRetentionPeriod", 0) < 30]
    evidence = {"total": len(dbs), "below_retention": weak}
    if weak:
        return ("warn", f"{len(weak)} database(s) below 30-day backup retention", evidence)
    return ("pass", "All databases meet backup retention policy", evidence)


@register_check("aws", "IN-04")
def cloudtrail_all_regions(conn: AWSConnector) -> CheckResult:
    ct = conn.session().client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    ok = any(t.get("IsMultiRegionTrail") for t in trails)
    evidence = {"trails": [t["Name"] for t in trails]}
    return ("pass", "Multi-region CloudTrail active", evidence) if ok \
        else ("fail", "No multi-region CloudTrail found", evidence)


@register_check("aws", "IN-05")
def tls_min_version(conn: AWSConnector) -> CheckResult:
    """ELBv2 listeners must use a TLS1.2+ security policy."""
    elb = conn.session().client("elbv2")
    weak = []
    for lb in elb.describe_load_balancers()["LoadBalancers"]:
        for lst in elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])["Listeners"]:
            pol = lst.get("SslPolicy", "")
            if pol and ("TLS-1-0" in pol or "TLS-1-1" in pol or "2015" in pol):
                weak.append(f'{lb["LoadBalancerName"]}:{lst["Port"]}')
    evidence = {"weak_listeners": weak}
    if weak:
        return ("fail", f"Listeners with weak TLS policy: {', '.join(weak)}", evidence)
    return ("pass", "All public listeners enforce TLS 1.2+", evidence)
