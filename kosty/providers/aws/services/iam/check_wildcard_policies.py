import fnmatch
import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import statements
from kosty.providers.aws.services.iam import _authz as authz
from typing import List, TYPE_CHECKING
from kosty.providers.aws.pagination import iter_items

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-009", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find policies with Action:* or Resource:*", region_scope="global")
def check_wildcard_policies(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag overly permissive policies granting god-mode access.

    Covers inline policies of users, roles and groups, plus customer-managed
    policies that are attached to at least one principal.
    """
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def flag(resource_id, arn, label, finding):
        level, predicate = finding
        severity, risk = _LEVELS[level]
        findings.append(Finding(
            check_id="aws-iam-009", service="IAM",
            resource_id=resource_id, region=region, account_id=account_id,
            issue=f"{label} {predicate}",
            severity=severity, finding_type=FindingType.SECURITY,
            risk=risk, arn=arn,
        ))

    snap = authz.snapshot(session, iam)
    if snap is not None:
        # Everything is in the account snapshot: no per-principal call.
        for kind, items, name_key, inline_key in (
                ('user', snap.users, 'UserName', 'UserPolicyList'),
                ('role', snap.roles, 'RoleName', 'RolePolicyList'),
                ('group', list(snap.groups.values()), 'GroupName', 'GroupPolicyList')):
            for principal in items:
                try:  # one unexpected entry must not abort the whole account
                    for policy in principal.get(inline_key, []) or []:
                        finding = _wildcard_finding(policy.get('PolicyDocument'))
                        if finding[0]:
                            flag(principal[name_key], principal['Arn'], f"Policy '{policy.get('PolicyName')}'", finding)
                except Exception as _exc:
                    handle_check_error(_exc)
        for arn, policy in snap.policies.items():
            try:
                if not policy.get('AttachmentCount'):
                    continue
                finding = _wildcard_finding(snap.policy_document(arn))
                if finding[0]:
                    flag(policy['PolicyName'], arn, f"Managed policy '{policy['PolicyName']}'", finding)
            except Exception as _exc:
                handle_check_error(_exc)
        return findings

    # Explicit calls (not operation names in variables): scripts/check_iam_policy.py
    # maps each one to the IAM action the documented policy must grant.
    inline_sources = (
        (lambda: iter_items(iam, 'list_users', 'Users'), 'UserName',
         lambda n: iter_items(iam, 'list_user_policies', 'PolicyNames', UserName=n),
         lambda n, p: iam.get_user_policy(UserName=n, PolicyName=p)),
        (lambda: iter_items(iam, 'list_roles', 'Roles'), 'RoleName',
         lambda n: iter_items(iam, 'list_role_policies', 'PolicyNames', RoleName=n),
         lambda n, p: iam.get_role_policy(RoleName=n, PolicyName=p)),
        (lambda: iter_items(iam, 'list_groups', 'Groups'), 'GroupName',
         lambda n: iter_items(iam, 'list_group_policies', 'PolicyNames', GroupName=n),
         lambda n, p: iam.get_group_policy(GroupName=n, PolicyName=p)),
    )
    for list_principals, name_key, list_policies, get_policy in inline_sources:
        try:
            for principal in list_principals():
                name = principal[name_key]
                try:
                    for pname in list_policies(name):
                        doc = get_policy(name, pname)['PolicyDocument']
                        finding = _wildcard_finding(doc)
                        if finding[0]:
                            flag(name, principal['Arn'], f"Policy '{pname}'", finding)
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as _exc:
            handle_check_error(_exc)

    try:
        for page in iam.get_paginator('list_policies').paginate(Scope='Local', OnlyAttached=True):
            for policy in page['Policies']:
                try:
                    version = iam.get_policy_version(PolicyArn=policy['Arn'],
                                                     VersionId=policy['DefaultVersionId'])
                    finding = _wildcard_finding(version['PolicyVersion']['Document'])
                    if finding[0]:
                        flag(policy['PolicyName'], policy['Arn'], f"Managed policy '{policy['PolicyName']}'", finding)
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


_READ_ONLY_PREFIXES = ('describe', 'list', 'get', 'batchget', 'head', 'view', 'lookup', 'search')

# Reads that return data, not metadata: on Resource * they expose every
# secret / object / parameter of the account, so they are not "read-only".
_SENSITIVE_READS = ('secretsmanager:getsecretvalue', 's3:getobject', 's3:getobjectversion',
                    'ssm:getparameter', 'ssm:getparameters', 'ssm:getparametersbypath',
                    'ssm:getparameterhistory', 'kms:decrypt', 'lambda:getfunction',
                    'ec2:getpassworddata', 'dynamodb:getitem', 'dynamodb:batchgetitem',
                    'ecr:getdownloadurlforlayer', 'ecr:batchgetimage', 'logs:getlogevents',
                    'dynamodb:query', 'dynamodb:scan', 'logs:filterlogevents', 'es:eshttpget',
                    'kinesis:getrecords', 'athena:getqueryresults', 'codecommit:getfile', 'codecommit:getblob',
                    'ec2:getlaunchtemplatedata', 'dynamodb:getrecords', 'lambda:getfunctionconfiguration',
                    'logs:getlogrecord',
                    # Get actions that issue credentials or return passwords (lot 176; Service
                    # Authorization Reference: "temporary credentials to access an Amazon
                    # Redshift database", "a database user name and temporary password",
                    # "temporary keys ... to connect to an instance", "the master user
                    # password", "a session token"); GetConnection(s) return the connection
                    # password unless HidePassword is set (Glue API reference); like
                    # GetFunction, GetLayerVersion returns a link to download the code.
                    'redshift:getclustercredentials', 'redshift:getclustercredentialswithiam',
                    'redshift-serverless:getcredentials', 'glue:getconnection', 'glue:getconnections',
                    'lightsail:getinstanceaccessdetails', 'lightsail:getrelationaldatabasemasteruserpassword',
                    'emr-containers:getmanagedendpointsessioncredentials', 'lambda:getlayerversion',
                    # GameLift: "a user name and secret (password)" / "(RSA private key)", "temporary
                    # AWS credentials"; IVS: the stream key's value (API references) (lot 176 review 3)
                    'gamelift:getinstanceaccess', 'gamelift:getcomputeaccess',
                    'ivs:getstreamkey', 'ivs:batchgetstreamkey',
                    # lot 179: every Get / BatchGet operation of botocore's models whose answer
                    # holds a credential, password, token or key, or stored content (a blob or
                    # stream), checked against its API reference / Service Authorization
                    # Reference (docs/SERVICES.md, "aws-iam-009"). A password / token / temporary
                    # credentials of a cluster, session, connection or another identity (not
                    # lakeformation:GetDataAccess nor s3:GetDataAccess: their credentials carry the
                    # caller's own Lake Formation / S3 Access Grants grants, and AWS's suggested Lake
                    # Formation personas allow GetDataAccess on "*"; nor Lake Formation's temporary
                    # Glue table / partition credentials and work unit results, limited by the
                    # caller's own Lake Formation grants likewise: lot 179 reviews):
                    'elasticmapreduce:getclustersessioncredentials', 'elasticmapreduce:getsessionendpoint',
                    'emr-serverless:getsessionendpoint', 'athena:getsessionendpoint', 'glue:getsessionendpoint',
                    'redshift:getidentitycenterauthtoken', 'redshift-serverless:getidentitycenterauthtoken',
                    'gamelift:getcomputeauthtoken',
                    'codepipeline:getjobdetails', 'codepipeline:getthirdpartyjobdetails',
                    'datazone:getenvironmentcredentials', 'datazone:getconnection',
                    'cognito-identity:getopenidtokenfordeveloperidentity', 'pca-connector-scep:getchallengepassword',
                    'bedrock-agentcore:getresourceapikey', 'bedrock-agentcore:getresourceoauth2token',
                    'finspace:getkxconnectionstring', 'acm:getacmeexternalaccountbindingcredentials',
                    'kinesisvideo:geticeserverconfig',
                    # ... a secret stored in a configuration (Amplify basic-auth user:password, a
                    # Glue job's source-control token, an IoT rule's Salesforce token / InfluxDB key):
                    'amplify:getapp', 'amplify:getbranch', 'glue:getjob', 'glue:getjobs', 'glue:batchgetjobs',
                    'iot:gettopicrule', 'iot:gettopicruledestination',
                    # ... stored data, like s3:GetObject: snapshot blocks, archives, objects, media,
                    # genomic and medical images, e-mail, query results, configurations, shadows
                    'ebs:getsnapshotblock', 'glacier:getjoboutput', 'mediastore:getobject',
                    'kinesisvideo:getmedia', 'kinesisvideo:getclip', 'kinesisvideo:getmediaforfragmentlist',
                    'kinesisvideo:gethlsstreamingsessionurl', 'kinesisvideo:getdashstreamingsessionurl',
                    'omics:getreadset', 'omics:getreference', 'medical-imaging:getimageframe',
                    'medical-imaging:getimagesetmetadata', 'workmailmessageflow:getrawmessagecontent',
                    'athena:getqueryresultsstream', 'athena:getqueryresultstream',
                    'appconfig:getlatestconfiguration', 'appconfig:getconfiguration',
                    'appconfig:gethostedconfigurationversion', 'iot:getthingshadow',
                    # lot 182: a sweep of every Get / BatchGet operation of botocore 1.44.19 and 1.43.1
                    # whose answer names a password, secret, credential, token, key, value, body,
                    # content, data, code, environment, URL, certificate or user data, or holds a blob
                    # / stream (docs/SERVICES.md, "aws-iam-009"), each checked against its API
                    # reference. A secret of a resource, a third party or another identity: client
                    # secrets (Amplify backend auth, Wickr, OpenTDF), API keys (API Gateway keys and
                    # usage plan keys, read as apigateway:GET; Amplify Gen 3, credential broker, Data
                    # Exchange, Pinpoint Baidu / FCM channels), stream keys and SRT passphrases (IVS),
                    # tokens (AgentCore workload and payment tokens, a Route 53 Global Resolver access token,
                    # a FHIR OAuth token, an appliance activation token), passwords, device private keys,
                    # a pipeline's RTMP push URL, a profile entry's settings ("sensitive"). Not rated (lot
                    # 182 review): cloudwatch:GetSpaceCredentialsForOrganization, which issues a member
                    # account's space credentials to the management / delegated-admin account only (and
                    # cloudwatch:Get* is in most monitoring roles), and invoicing:
                    # GetProcurementPortalPreference, a beta API whose shared secret is unconfirmed; nor
                    # macie2:GetSensitiveDataOccurrences, whose samples also need the discovery result, the
                    # KMS key and, with user credentials, the S3 object, each rated on its own (Macie User
                    # Guide, "Configuration options for retrieving sensitive data samples"; review 2):
                    'amplifybackend:getbackendauth', 'amplifygen3:getapikey', 'apigateway:get',
                    'backup-external:getactivationcredentials', 'bedrock-agentcore:getresourcepaymenttoken',
                    'bedrock-agentcore:getworkloadaccesstoken', 'bedrock-agentcore:getworkloadaccesstokenforjwt',
                    'bedrock-agentcore:getworkloadaccesstokenforuserid', 'chime:getmediapipeline',
                    'cloudextensions:getprofileentry', 'credentialbroker:getapikey',
                    'credentialbroker:getoauthtoken', 'dataexchange:getasset', 'dataexchange:getjob',
                    'health-agent:getpatientinsightsjob', 'iotwireless:getwirelessdevice', 'ivs:getchannel', 'ivs:batchgetchannel', 'ivs:getstreamsession',
                    'ivs:getingestconfiguration', 'lightsail:getrelationaldatabase', 'lightsail:getrelationaldatabases',
                    'mobiletargeting:getbaiduchannel', 'mobiletargeting:getgcmchannel',
                    'route53globalresolver:getaccesstoken', 'ssm:getmaintenancewindowtask', 'wickr:getoidcinfo',
                    'wickr:getopentdfconfig',
                    # ... environment variables returned in clear, as lambda:GetFunctionConfiguration
                    # (CodeBuild "strongly discourage[s]" PLAINTEXT variables for sensitive values,
                    # yet returns them):
                    'appsync:getgraphqlapienvironmentvariables', 'bedrock-agentcore:getagentruntime',
                    'cleanrooms-ml:gettrainedmodelinferencejob', 'codebuild:batchgetbuildbatches',
                    'codebuild:batchgetbuilds', 'codebuild:batchgetprojects', 'codebuild:batchgetsandboxes',
                    'codepipeline:getpipeline', 'devicefarm:getproject', 'devicefarm:getrun',
                    'gameliftstreams:getstreamsession', 'gameliftstreams:getstreamurl',
                    'greengrass:getfunctiondefinitionversion', 'lambda:getmicrovmimageversion',
                    'lightsail:getcontainerservicedeployments', 'airflow-serverless:getworkflow',
                    # ... code the account deploys, as lambda:GetFunction (functions, resolvers, flow
                    # nodes, component recipes and artifacts, SSM documents, user data):
                    'appsync:getfunction', 'appsync:getresolver', 'bedrock:getflow', 'bedrock:getflowversion',
                    'cloudfront:getfunction', 'cloudfront:getconnectionfunction', 'greengrass:getcomponent',
                    'greengrass:getcomponentversionartifact', 'imagebuilder:getcomponent', 'imagebuilder:getimage',
                    'imagebuilder:getimagerecipe', 'ssm:getdocument',
                    # ... stored data, as s3:GetObject: files, packages, messages, records, media,
                    # documents, agent memory, query results, stream records, end users' requests:
                    'aidevops:getassetcontent', 'aidevops:getassetfile', 'amplifygen3:getfile',
                    'bedrock:getdocumentcontent', 'bedrock:getinvocationstep', 'bedrock-agentcore:getdataset',
                    'bedrock-agentcore:getevent', 'bedrock-agentcore:getmemoryrecord', 'cases:getcase',
                    'cassandra:getrecords', 'chime:getchannelmessage', 'clouddirectory:getlinkattributes',
                    'clouddirectory:getobjectattributes', 'cloudfront-keyvaluestore:getkey',
                    'codeartifact:getpackageversionasset', 'codecommit:getblobdifferences', 'connect:getattachedfile',
                    'elasticloadbalancing:getproxyconfigurationcontents', 'frauddetector:geteventpredictionmetadata',
                    'gamelift:getgamesessionlogurl', 'iot:getcommandexecution', 'iot:getretainedmessage',
                    'iotsitewise:batchgetassetpropertyaggregates', 'iotsitewise:batchgetassetpropertyvalue',
                    'iotsitewise:batchgetassetpropertyvaluehistory', 'iotsitewise:getassetpropertyaggregates',
                    'iotsitewise:getassetpropertyvalue', 'iotsitewise:getassetpropertyvaluehistory',
                    'iotsitewise:getcapturedata', 'iotsitewise:getinterpolatedassetpropertyvalues',
                    'iottwinmaker:getpropertyvaluehistory', 'iotwireless:getresourceposition',
                    'lambda:getdurableexecutionhistory', 'lex:getsession', 'logs:getqueryresults',
                    'logs:getlogobject',   # no action of its own in the SAR yet: listed in case IAM names it so
                    'neptune-db:getstreamrecords', 'osm:batchgetevent',
                    'osm:getevent', 'osm:getmemory', 'profile:batchgetcalculatedattributeforprofile',
                    'profile:batchgetintentforprofile', 'profile:getcalculatedattributeforprofile',
                    'profile:getprofilehistoryrecord', 'profile:getprofilerecommendations',
                    'rekognition:getfacelivenesssessionresults', 's3:getobjectannotation', 's3vectors:getvectors',
                    'sdb:getattributes', 'security-ir:getcaseattachmentdownloadurl', 'ses:getarchivemessagecontent',
                    'ses:getarchivemessage',   # a pre-signed link to the raw message (third pass: links)
                    'states:getexecutionhistory', 'textract:getexpenseanalysis', 'textract:getlendinganalysis',
                    # (their siblings returning the text of the other analyses, not hits of the sweep)
                    'textract:getdocumentanalysis', 'textract:getdocumenttextdetection',
                    'tnb:getsolfunctionpackagecontent',
                    'waf:getsampledrequests', 'waf-regional:getsampledrequests', 'wafv2:getsampledrequests',
                    'wisdom:getcontent', 'wisdom:getimportjob', 'wisdom:getnextmessage',
                    # ... and, from a second pass over the members botocore marks "sensitive" whose name
                    # holds token / key / secret / password: a bot's outgoing-endpoint token, a
                    # connection's activation key, a Z-Wave device key, an activity task's input (its
                    # poll also takes the task from the workers)
                    'chime:getbot', 'interconnect:getconnection', 'iotmanagedintegrations:getmanagedthing',
                    'states:getactivitytask',
                    # lot 184: every member botocore 1.44.19 / 1.43.1 marks `sensitive` in a Get / BatchGet
                    # answer, whatever its name (lot 182 read only those named after a token, key, secret
                    # ...), classified member by member with the same rules (docs/SERVICES.md, "aws-iam-009"):
                    # HIGH only for a secret, a credential or stored content the answer is documented to
                    # hold. A secret of a resource, a third party or another identity: an embed URL opening
                    # a QuickSight session, an attendee's join token, licence keys, an activation code, VPN
                    # pre-shared keys in a sample configuration, a device session's bearer endpoint,
                    # CloudFront origin custom header values ("Treat header names and values as secure
                    # credentials": CloudFront Developer Guide, "Restrict access to Application Load
                    # Balancers"), task parameters / Lambda payloads (as ssm:GetMaintenanceWindowTask):
                    'quicksight:getsessionembedurl', 'quicksight:getdashboardembedurl', 'chime:getattendee',
                    'evs:getenvironment', 'thinclient:getenvironment', 'ec2:getvpnconnectiondevicesampleconfiguration',
                    'devicefarm:getremoteaccesssession', 'cloudfront:getdistribution', 'cloudfront:getdistributionconfig',
                    'ssm:getmaintenancewindowexecutiontask', 'ssm:getmaintenancewindowexecutiontaskinvocation',
                    'arc-region-switch:getplan', 'arc-region-switch:getplanexecution', 'arc-region-switch:getplaninregion',
                    # ... environment variables returned in clear (Amplify Gen 3's PLAINTEXT values, as
                    # CodeBuild's; MWAA configuration options are set as environment variables; EMR
                    # Serverless driverEnv / executorEnv properties):
                    'lambda:getwebfunctionrevision', 'amplifygen3:getdeployment', 'amplifygen3:getintegrationconfiguration',
                    'bedrock-agentcore:getharness', 'airflow:getenvironment', 'airflow-serverless:getworkflowrun',
                    'emr-serverless:getapplication', 'emr-serverless:getjobrun', 'emr-serverless:getsession',
                    # ... code the account deploys or runs (sandbox commands, worker scripts and job
                    # templates, skill packages):
                    'codebuild:batchgetcommandexecutions', 'deadline:batchgetjobentity', 'deadline:getfleet',
                    'deadline:getqueueenvironment', 'agent-registry:getregistryrecord',
                    # the IAM action of BatchGetDiscoverableRegistryRecord, which has none of its own
                    # (Amazon Bedrock AgentCore Developer Guide, registry IAM permissions; botocore has no
                    # GetDiscoverableRegistryRecord operation): lot 188
                    'agent-registry:getdiscoverableregistryrecord',
                    # ... the code snippets of Amazon Inspector code-vulnerability findings: they "can show
                    # hardcoded credentials and other sensitive materials" (Amazon Inspector User Guide,
                    # "Amazon Inspector Lambda code scanning"; lot 188)
                    'inspector2:batchgetcodesnippet',
                    # ... stored data: execution / task inputs and results, records read from a source,
                    # end-customer records (profiles, CRM contacts, patients, payment wallets, phone
                    # numbers of a proxy session, fraud events), device positions (as
                    # iotwireless:GetResourcePosition) and states, message records, links to a document's
                    # source or an export file (as ses:GetArchiveMessage), agent session traces:
                    'lambda:getdurableexecution', 'glue:getentityrecords', 'datazone:getnotebook',
                    'datazone:getnotebookrun', 'sagemaker:getsamplingoperationresult', 'bedrock:getevaluationjob',
                    'profile:batchgetprofile', 'profile:getsegmentmembership', 'health-agent:getmedicalcodingjob',
                    'bedrock-agentcore:getpaymentinstrument', 'bedrock-agentcore:getrecommendation',
                    'chime:getproxysession', 'frauddetector:getevent',
                    'partnercentral:getawsopportunitysummary', 'partnercentral:getchannelcontract',
                    'partnercentral:getcustomeraccountbulkjobreporturl', 'partnercentral:getengagement',
                    'partnercentral:getopportunity', 'partnercentral:getresourcesnapshot',
                    'personalize:getpersonalizedranking', 'personalize:getrecommendations', 'wisdom:getrecommendations',
                    'geo:batchgetdeviceposition', 'geo:getdeviceposition', 'geo:getdevicepositionhistory',
                    'iotmanagedintegrations:getmanagedthingstate', 'ses:getarchivesearchresults',
                    'ses:getmessageinsights', 'ses:getexportjob', 'workdocs:getdocumentversion')
                    # Not rated (lot 188, known limits): iot:GetPackageVersion (its recipe and attributes
                    # are sensitive for botocore, but no AWS page documents a secret or code there),
                    # codeguru-security:GetFindings / BatchGetFindings (code snippets of findings; the
                    # service was discontinued on 2025-11-20) and continuum:GetCodeFinding (a finding's
                    # vulnerable code fragment; no AWS page documents secrets in it).
                    # Not rated (known limits, docs/SERVICES.md): cloudwatch omni GetLookupData (a lookup
                    # table's rows) has no IAM action in the SAR yet and would rate cloudwatch:Get* HIGH;
                    # Lex V1's retired GetBotChannelAssociation(s), launchwizard:GetDeployment and
                    # workspaces-web:GetIdentityProvider document secrets in their configuration but
                    # whether the answer returns them unmasked is unconfirmed (lot 184 review).


_LEVELS = {
    'low': (Severity.LOW, "Broad read-only or telemetry-only access"),
    'medium': (Severity.MEDIUM, "Every action of a service on specific resources"),
    'high': (Severity.HIGH, "Privilege escalation risk"),
}
_RANK = {None: 0, 'low': 1, 'medium': 2, 'high': 3}


# Resource types written "type*" (no separator) in policies.
_RESOURCE_TYPES = frozenset({
    'role', 'user', 'group', 'policy', 'instance-profile', 'parameter', 'secret', 'table', 'function',
    'key', 'alias', 'log-group', 'stream', 'instance', 'volume', 'snapshot', 'image', 'layer', 'repository',
    'cluster', 'db', 'domain', 'bucket', 'certificate', 'distribution', 'loadbalancer', 'targetgroup',
    'state-machine', 'workgroup', 'project', 'launch-template',
})

# Services whose ARNs end with a bare name (no type): orders-* is a name prefix.
_BARE_NAME_SERVICES = frozenset({'sqs', 'sns', 'codecommit', 'execute-api'})   # execute-api: <api-id>/...


def _every_of_a_type(name: str, service: str = '') -> bool:
    """`log-group:*`, `log-group:*:*`, `log-group:*:log-stream:*`, `function:*:*`,
    `role/*`, `table/*/stream/*`: one resource type followed only by wildcards
    (and sub-type names)."""
    if service.lower() in _BARE_NAME_SERVICES:
        return False
    if re.fullmatch(r'[A-Za-z][\w-]*[:/][*/:]*\*(?::log-stream:\*|/(?:stream|index|backup|export)/\*)?', name):
        return True
    # role*, parameter*, role/?*: only for a resource TYPE (an SQS queue or SNS
    # topic ARN ends with a bare name: orders-* is a name prefix, not a type)
    match = re.fullmatch(r'([A-Za-z][\w-]*?)(?:[:/]\?)?\*', name)
    return bool(match) and match.group(1).lower() in _RESOURCE_TYPES


# API Gateway paths whose GET returns API key values (Service Authorization Reference, Amazon API
# Gateway Management, resource types ApiKeys, ApiKey, UsagePlanKeys, UsagePlanKey: GetApiKeys /
# GetApiKey with includeValue(s), GetUsagePlanKeys / GetUsagePlanKey), the ids written two unrelated
# ways with their real lengths (API key ids 10 characters, usage plan ids 6): a pattern matching both
# forms of one type reads every key of the account (`/apikeys*`, `/apikeys/?*`, `/apikeys/??????????`,
# `/usageplans/*/keys`, `/usageplans/??????/keys`, `/usageplans/*/keys/*`, `/usageplans/*`), not one key
# or the keys of one usage plan (`/apikeys/k1`, `/usageplans/p1/keys`) (lot 184).
_API_KEY_PATHS = (
    ('/apikeys',),
    ('/apikeys/abcdefghij', '/apikeys/0123456789'),
    ('/usageplans/abcdef/keys', '/usageplans/012345/keys'),
    ('/usageplans/abcdef/keys/klmnopqrst', '/usageplans/012345/keys/9876543210'),
)


def _covers_every_api_key(name: str) -> bool:
    """True when the API Gateway resource path pattern *name* covers every API key (IAM glob)."""
    from kosty.providers.aws.services.iam._permissions import _glob
    return any(all(_glob(path, name) for path in paths) for paths in _API_KEY_PATHS)


def _on_every_resource(stmt) -> bool:
    """Resource "*", NotResource, or an ARN naming every resource of its service.

    ``arn:aws:s3:::*`` / ``arn:aws:s3:::*/*`` (every bucket / object; in S3 the
    first segment is the bucket), ``arn:aws:secretsmanager:*:*:secret:*`` or
    ``arn:aws:iam::*:role/*`` (a resource type, then only wildcards).
    """
    if 'NotResource' in stmt:
        return True
    resources = stmt.get('Resource', [])
    for resource in resources if isinstance(resources, list) else [resources]:
        resource = str(resource)
        if resource == '*':
            return True
        # an incomplete ARN (arn:aws:iam) is completed with '*' fields by IAM
        from kosty.providers.aws.services.iam._permissions import _complete_arn
        parts = str(_complete_arn(resource)).split(':', 5)
        if len(parts) != 6:
            continue
        if not parts[1] or not parts[2] or (parts[2].lower() == 'iam' and not parts[4]):
            continue   # empty partition / service, or an IAM ARN without account: matches nothing
        service, name = parts[2], parts[5]
        if '*' in service or set(name) <= {'*', '/'}:
            return True
        if service.lower() != 's3' and _every_of_a_type(name, service):
            return True
        # API Gateway resources are paths: apigateway:GET on a pattern covering every API key reads
        # the key values, as on "*" (lot 182 reviews; lot 184)
        if service.lower() == 'apigateway' and _covers_every_api_key(name):
            return True
    return False


# IAM writes that escalate privileges on the resource they act on (aws-iam-018's paths of one IAM
# action), by the IAM resource type of its ARN: a role (its trust policy and policies; passing it to a
# service), a user (keys, password, policies), a group (members, policies), a managed policy (versions).
_ESCALATING_WRITES = (
    ('role', 'roles', ('iam:passrole', 'iam:updateassumerolepolicy', 'iam:putrolepolicy', 'iam:attachrolepolicy')),
    ('user', 'users', ('iam:createaccesskey', 'iam:createloginprofile', 'iam:updateloginprofile',
                       'iam:putuserpolicy', 'iam:attachuserpolicy')),
    ('group', 'groups', ('iam:addusertogroup', 'iam:putgrouppolicy', 'iam:attachgrouppolicy')),
    ('policy', 'policies', ('iam:createpolicyversion', 'iam:setdefaultpolicyversion')),
)


def _escalation_targets(stmt, allowed) -> str:
    """'roles', 'roles and users', 'roles, users and groups' ...: the IAM resource types of *stmt*'s Resource ARNs (one role, a
    pattern of users ...) on which an action *allowed* (a predicate on a lower-case action) escalates
    privileges (_ESCALATING_WRITES); '' when none. A wildcard on a role ARN lets one rewrite its trust
    policy or pass it: rated as an escalation, not as "every action on specific resources" (lot 191).
    A name pattern counts for every type it may name (`role/app`, `r*`, `*admin*`, `*/admin`), but not
    the resources no one can change (review of lot 191): service-linked roles (`role/aws-service-role/`,
    owned by their AWS service, as iam-018's is_service_linked_role reads them) and AWS managed
    policies (account `aws`: no CreatePolicyVersion / SetDefaultPolicyVersion on them)."""
    from kosty.providers.aws.services.iam._permissions import _complete_arn, _may_start_with
    resources = stmt.get('Resource', [])
    names = []
    for resource in resources if isinstance(resources, list) else [resources]:
        parts = str(_complete_arn(str(resource))).split(':', 5)
        if len(parts) == 6 and parts[1] and parts[2].lower() == 'iam' and parts[4]:
            names.append((parts[4], parts[5]))   # (an IAM ARN without partition or account matches nothing)

    def names_some(kind, account, name):
        if kind == 'role' and name.startswith('role/aws-service-role/'):
            return False
        if kind == 'policy' and account == 'aws':
            return False
        return _may_start_with(name, f'{kind}/')
    found = [label for kind, label, writes in _ESCALATING_WRITES
             if any(names_some(kind, account, name) for account, name in names)
             and any(allowed(action) for action in writes)]
    return ' and '.join(filter(None, (', '.join(found[:-1]), found[-1]))) if found else ''


# Write actions that only emit telemetry: they cannot change permissions or data.
_TELEMETRY_WRITES = frozenset({
    'logs:createloggroup', 'logs:createlogstream', 'logs:putlogevents',
    'xray:puttracesegments', 'xray:puttelemetryrecords', 'cloudwatch:putmetricdata',
})


def _wildcard_finding(doc):
    """(level, predicate) of the broadest grant in *doc*, or (None, None).

    'high' for Action * / service:* / NotAction on every resource, or on IAM roles, users, groups
    or policies whose escalating writes they allow (_escalation_targets), for write actions or
    sensitive reads on every resource; 'medium' for Action * / service:* / NotAction on
    named resources (s3:* on one bucket); 'low' when only read-only actions
    (Describe*/List*/Get*...) apply to every resource. Read-only Describe
    calls only accept Resource *, so they are not a privilege escalation
    risk. Allow + NotResource applies to every resource but the listed ones.
    *predicate* says what was found, for the finding text.
    """
    from kosty.providers.aws.services.iam._permissions import _ACTION_SAMPLES, _glob
    level, predicate = None, None
    for stmt in statements(doc):
        if stmt.get('Effect') != 'Allow':
            continue

        key = 'NotAction' if 'NotAction' in stmt else 'Action'
        actions = stmt.get(key, [])
        if not isinstance(actions, list):
            actions = [actions]
        actions = [str(a) for a in actions]
        patterns = [a.lower() for a in actions]
        service_wide = [a for a in actions if a.endswith(':*')]
        if key == 'NotAction' and any(all(_glob(sample, p) for sample in _ACTION_SAMPLES) for p in patterns
                                      if set(p) <= set('*?:')):
            continue   # NotAction "*" (or "*:*"): every action excluded, nothing allowed (review of lot 191)
        if key == 'NotAction':
            # Allow everything except the listed actions: rated as Action * on the same resources
            # (near administrator on every resource, NotAction [iam:*] is PowerUser-like; on named
            # resources, every action on them). 737934c rated it HIGH whatever the Resource (lot 191).
            what = 'uses NotAction (every action except those listed)'
        elif '*' in actions or service_wide:
            what = 'uses Action:*' if '*' in actions else f'uses a service-wide action ({service_wide[0]})'
        else:
            what = None
        if what is not None:
            if _on_every_resource(stmt):
                return 'high', what
            # (an action the statement allows: matched by Action, or by none of NotAction)
            targets = _escalation_targets(stmt, lambda action, patterns=patterns, negated=key == 'NotAction':
                                          any(_glob(action, p) for p in patterns) != negated)
            if targets:
                return 'high', f'{what} on IAM {targets} (privilege escalation)'
            # s3:* on one bucket: every action, but on named resources only.
            if _RANK[level] < _RANK['medium']:
                level, predicate = 'medium', f'{what} on specific resources'
            continue
        if 'NotResource' in stmt:
            on_every = 'every resource (NotResource)'
        else:
            resources = stmt.get('Resource', [])
            if not isinstance(resources, list):
                resources = [resources]
            if '*' in resources:
                on_every = 'Resource:*'
            elif _on_every_resource(stmt):
                # arn:aws:s3:::*/*, ...:secret:*: every resource, written as an ARN
                on_every = 'every resource (' + next(str(r) for r in resources if _on_every_resource({'Resource': r})) + ')'
            else:
                continue
        verbs = [a.split(':', 1)[-1].lower() for a in actions]
        if any(fnmatch.fnmatchcase(sensitive, str(a.lower().replace('[', '[[]'))) for a in actions for sensitive in _SENSITIVE_READS):
            return 'high', f'allows sensitive reads on {on_every}'
        if all(v.startswith(_READ_ONLY_PREFIXES) for v in verbs):
            if level is None:
                level, predicate = 'low', f'grants read-only actions on {on_every}'
        elif all(v.startswith(_READ_ONLY_PREFIXES) or a.lower() in _TELEMETRY_WRITES for a, v in zip(actions, verbs)):
            # Logs / traces / metrics a workload writes, with reads (the Lambda
            # console's execution policy, the CloudWatch agent, the X-Ray
            # daemon): no escalation.
            if level is None:
                level, predicate = 'low', f'writes telemetry only (logs, traces, metrics) on {on_every}'
        else:
            return 'high', f'allows write actions on {on_every}'
    return level, predicate


def _wildcard_level(doc):
    """'high', 'medium', 'low' or None (see _wildcard_finding)."""
    return _wildcard_finding(doc)[0]


def _has_wildcard(doc):
    """Backward-compatible boolean form of _wildcard_level."""
    return _wildcard_level(doc) is not None
