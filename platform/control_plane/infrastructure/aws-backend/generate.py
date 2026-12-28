"""Generate the standalone AWS backend stacks. Run with uv --with python-hcl2."""
from pathlib import Path
import argparse
import ast
import json
from urllib.parse import urlsplit
import hcl2

HERE = Path(__file__).resolve().parent
CP = HERE.parent.parent
PREFIX = 'ck-agentic-platform'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--site-url', required=True, help='HTTPS origin of the deployed frontend, without a path')
args = parser.parse_args()
site = urlsplit(args.site_url)
if site.scheme != 'https' or not site.hostname or site.username or site.password or site.path not in ('', '/') or site.query or site.fragment:
    parser.error('--site-url must be an HTTPS origin without credentials, a path, query or fragment')
SITE = args.site_url.rstrip('/')
ref = lambda n: {'Ref': n}
get = lambda n, a='Arn': {'Fn::GetAtt': [n, a]}
sub = lambda s: {'Fn::Sub': s}

def clean(x):
    if isinstance(x, dict): return {clean(k): clean(v) for k, v in x.items() if k != '__is_block__'}
    if isinstance(x, list): return [clean(v) for v in x]
    if isinstance(x, str) and x.startswith('"'):
        try: return json.loads(x)
        except json.JSONDecodeError: pass
    return x

def resource(kind, **props): return {'Type': 'AWS::'+kind, 'Properties': props}
def retain(r): return {**r, 'DeletionPolicy': 'Retain', 'UpdateReplacePolicy': 'Retain'}
def stmt(actions, resources='*'): return {'Effect': 'Allow', 'Action': actions, 'Resource': resources}
def policy(statements): return {'Version': '2012-10-17', 'Statement': statements}
def trust(service): return policy([{'Effect':'Allow','Action':'sts:AssumeRole','Principal':{'Service':service}}])
def output(value): return {'Value': value}
def write(name, template): (HERE/name).write_text(json.dumps(template, indent=2)+'\n')

r = {}
r['Vpc'] = resource('EC2::VPC', CidrBlock='10.74.0.0/16', EnableDnsSupport=True, EnableDnsHostnames=True, Tags=[{'Key':'Name','Value':PREFIX}])
r['Igw'] = resource('EC2::InternetGateway')
r['IgwAttachment'] = resource('EC2::VPCGatewayAttachment', VpcId=ref('Vpc'), InternetGatewayId=ref('Igw'))
r['PublicRoutes'] = resource('EC2::RouteTable', VpcId=ref('Vpc'))
r['InternetRoute'] = {**resource('EC2::Route', RouteTableId=ref('PublicRoutes'), DestinationCidrBlock='0.0.0.0/0', GatewayId=ref('Igw')), 'DependsOn':'IgwAttachment'}
for idx in range(2):
    az = {'Fn::Select':[idx,{'Fn::GetAZs':''}]}
    for kind, base in [('Public',0),('Private',10)]:
        name=f'{kind}Subnet{idx}'
        r[name] = resource('EC2::Subnet', VpcId=ref('Vpc'), CidrBlock=f'10.74.{base+idx}.0/24', AvailabilityZone=az, MapPublicIpOnLaunch=kind=='Public')
        if kind=='Public': r[name+'Route'] = resource('EC2::SubnetRouteTableAssociation', SubnetId=ref(name), RouteTableId=ref('PublicRoutes'))
for name in ['TaskSg','AlbSg','LinkSg','DatabaseSg']:
    r[name] = resource('EC2::SecurityGroup', GroupDescription=PREFIX+' '+name, VpcId=ref('Vpc'))
for name, source, target, port in [('LinkToAlb','LinkSg','AlbSg',80),('AlbToTask','AlbSg','TaskSg',8000),('TaskToDb','TaskSg','DatabaseSg',5432)]:
    r[name] = resource('EC2::SecurityGroupIngress', GroupId=ref(target), SourceSecurityGroupId=ref(source), IpProtocol='tcp', FromPort=port, ToPort=port)
r['Repository'] = retain(resource('ECR::Repository', RepositoryName=PREFIX+'-backend', ImageScanningConfiguration={'ScanOnPush':True}, ImageTagMutability='IMMUTABLE', LifecyclePolicy={'LifecyclePolicyText': json.dumps({'rules':[{'rulePriority':1,'description':'Retain latest ten builds','selection':{'tagStatus':'any','countType':'imageCountMoreThan','countNumber':10},'action':{'type':'expire'}}]})}))
r['DatabaseSecret'] = retain(resource('SecretsManager::Secret', GenerateSecretString={'SecretStringTemplate':'{"username":"ckadmin"}','GenerateStringKey':'password','PasswordLength':40,'ExcludePunctuation':True}))
r['SigningSecret'] = retain(resource('SecretsManager::Secret', GenerateSecretString={'PasswordLength':64,'ExcludePunctuation':True}))
# The keys of the Langfuse and LiteLLM edge gates. Named, because modules/build_authority grants each build its own by name.
for logical, audience in [('LangfuseSigningSecret','langfuse-admin'),('LitellmSigningSecret','litellm-admin')]:
    r[logical] = retain(resource('SecretsManager::Secret', Name=f'ck-edge-signing/{PREFIX}/{audience}', GenerateSecretString={'PasswordLength':64,'ExcludePunctuation':True}))
r['DatabaseSubnets'] = resource('RDS::DBSubnetGroup', DBSubnetGroupDescription='Private control-plane database subnets', SubnetIds=[ref('PrivateSubnet0'),ref('PrivateSubnet1')])
r['Database'] = resource('RDS::DBInstance', Engine='postgres', EngineVersion='16', DBInstanceClass='db.t4g.micro', AllocatedStorage='20', StorageType='gp3', StorageEncrypted=True, DBName='controlplane', MasterUsername=sub('{{resolve:secretsmanager:${DatabaseSecret}:SecretString:username}}'), MasterUserPassword=sub('{{resolve:secretsmanager:${DatabaseSecret}:SecretString:password}}'), DBSubnetGroupName=ref('DatabaseSubnets'), VPCSecurityGroups=[ref('DatabaseSg')], PubliclyAccessible=False, BackupRetentionPeriod=7, MultiAZ=False, AutoMinorVersionUpgrade=True, CopyTagsToSnapshot=True)
r['Database']['DeletionPolicy']='Snapshot';r['Database']['UpdateReplacePolicy']='Snapshot'
r['Artifacts'] = retain(resource('S3::Bucket', PublicAccessBlockConfiguration={'BlockPublicAcls':True,'IgnorePublicAcls':True,'BlockPublicPolicy':True,'RestrictPublicBuckets':True}, BucketEncryption={'ServerSideEncryptionConfiguration':[{'ServerSideEncryptionByDefault':{'SSEAlgorithm':'AES256'}}]}, VersioningConfiguration={'Status':'Enabled'}, LifecycleConfiguration={'Rules':[
    # Secure validation datasets (secure/jobs.py): rows carry a 180-day ttl, so their objects go at 181 days. Versioned bucket:
    # old versions and delete markers are bounded too, and an abandoned multipart upload cannot linger. Only this prefix.
    {'Id':'secure-jobs-datasets-retention','Status':'Enabled','Prefix':'secure-jobs/','ExpirationInDays':181,'NoncurrentVersionExpiration':{'NoncurrentDays':7},'AbortIncompleteMultipartUpload':{'DaysAfterInitiation':7}},
    {'Id':'secure-jobs-delete-markers','Status':'Enabled','Prefix':'secure-jobs/','ExpiredObjectDeleteMarker':True}]}))
r['ArtifactsPolicy'] = resource('S3::BucketPolicy', Bucket=ref('Artifacts'), PolicyDocument=policy([{'Effect':'Deny','Principal':'*','Action':'s3:*','Resource':[get('Artifacts'),sub('${Artifacts.Arn}/*')],'Condition':{'Bool':{'aws:SecureTransport':'false'}}}]))
with (CP/'infrastructure/modules/dynamodb/main.tf').open() as f: tables=clean(hcl2.load(f))['resource']
table_keys={}
for item in tables:
    for key, t in item.get('aws_dynamodb_table',{}).items():
        suffix=t['name'].replace('${var.name_prefix}-','')
        logical='Table'+''.join(p.title() for p in key.split('_'))
        props={'TableName':PREFIX+'-'+suffix,'BillingMode':'PAY_PER_REQUEST','AttributeDefinitions':[{'AttributeName':a['name'],'AttributeType':a['type']} for a in t['attribute']], 'KeySchema':[{'AttributeName':t['hash_key'],'KeyType':'HASH'}], 'SSESpecification':{'SSEEnabled':True},'PointInTimeRecoverySpecification':{'PointInTimeRecoveryEnabled':True}}
        if t.get('range_key'): props['KeySchema'].append({'AttributeName':t['range_key'],'KeyType':'RANGE'})
        if t.get('global_secondary_index'):
            props['GlobalSecondaryIndexes']=[]
            for i in t['global_secondary_index']:
                ix={'IndexName':i['name'],'KeySchema':[{'AttributeName':i['hash_key'],'KeyType':'HASH'}],'Projection':{'ProjectionType':i['projection_type']}}
                if i.get('range_key'): ix['KeySchema'].append({'AttributeName':i['range_key'],'KeyType':'RANGE'})
                props['GlobalSecondaryIndexes'].append(ix)
        if t.get('ttl'):
            ttl=t['ttl'][0];props['TimeToLiveSpecification']={'AttributeName':ttl['attribute_name'],'Enabled':ttl['enabled']}
        r[logical]=retain(resource('DynamoDB::Table',**props));table_keys[suffix]=logical
# Settings are the runtime contract. Provision the additional Govern stores too.
env_tables={}
settings_ast=ast.parse((CP/'backend/src/core/config.py').read_text())
for node in ast.walk(settings_ast):
    if not isinstance(node,ast.AnnAssign) or not isinstance(node.target,ast.Name): continue
    key=node.target.id
    if not key.endswith('_TABLE_NAME'):continue
    default=''
    if isinstance(node.value,ast.Call):
        for kw in node.value.keywords:
            if kw.arg=='default' and isinstance(kw.value,ast.Constant):default=kw.value.value
    suffix=default.removeprefix('fsi-control-plane-') if default.startswith('fsi-control-plane-') else key.removesuffix('_TABLE_NAME').lower().replace('_','-')
    if suffix not in table_keys:
        logical='Table'+''.join(p.title() for p in suffix.split('-'))
        r[logical]=retain(resource('DynamoDB::Table',TableName=PREFIX+'-'+suffix,BillingMode='PAY_PER_REQUEST',AttributeDefinitions=[{'AttributeName':k,'AttributeType':'S'} for k in ['pk','sk']],KeySchema=[{'AttributeName':'pk','KeyType':'HASH'},{'AttributeName':'sk','KeyType':'RANGE'}],SSESpecification={'SSEEnabled':True},PointInTimeRecoverySpecification={'PointInTimeRecoveryEnabled':True}))
        table_keys[suffix]=logical
    env_tables[key]=PREFIX+'-'+suffix
# A small process-level store lives outside Settings.
r['TableHarnessKillswitch']=retain(resource('DynamoDB::Table',TableName=PREFIX+'-harness-killswitch',BillingMode='PAY_PER_REQUEST',AttributeDefinitions=[{'AttributeName':k,'AttributeType':'S'} for k in ['pk','sk']],KeySchema=[{'AttributeName':'pk','KeyType':'HASH'},{'AttributeName':'sk','KeyType':'RANGE'}],PointInTimeRecoverySpecification={'PointInTimeRecoveryEnabled':True},SSESpecification={'SSEEnabled':True}))
env_tables['GOVERN_KILLSWITCH_TABLE_NAME']=PREFIX+'-harness-killswitch'
# Secure integration stores (design spec section 4). They are not Settings fields on purpose: the
# registry reads the environment variable directly, so this lane stays out of core/config.py.
for env_key, suffix in [('SECURE_INTEGRATIONS_TABLE_NAME','secure-integrations'),('SECURE_OPERATIONS_TABLE_NAME','secure-operations')]:
    logical='Table'+''.join(p.title() for p in suffix.split('-'))
    r[logical]=retain(resource('DynamoDB::Table',TableName=PREFIX+'-'+suffix,BillingMode='PAY_PER_REQUEST',AttributeDefinitions=[{'AttributeName':k,'AttributeType':'S'} for k in ['pk','sk']],KeySchema=[{'AttributeName':'pk','KeyType':'HASH'},{'AttributeName':'sk','KeyType':'RANGE'}],SSESpecification={'SSEEnabled':True},PointInTimeRecoverySpecification={'PointInTimeRecoveryEnabled':True}))
    if suffix=='secure-operations':
        # Rows carry `ttl` (epoch seconds) except datasets, which must outlive the runs that cite them.
        r[logical]['Properties']['TimeToLiveSpecification']={'AttributeName':'ttl','Enabled':True}
    table_keys[suffix]=logical
    env_tables[env_key]=PREFIX+'-'+suffix
# Coding devices, policy versions, sessions, and evidence. Only ephemeral rows carry TTL.
coding_table_name = PREFIX + '-coding'
r['TableCoding'] = retain(resource(
    'DynamoDB::Table',
    TableName=coding_table_name,
    BillingMode='PAY_PER_REQUEST',
    AttributeDefinitions=[{'AttributeName': key, 'AttributeType': 'S'} for key in ('pk', 'sk')],
    KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}, {'AttributeName': 'sk', 'KeyType': 'RANGE'}],
    SSESpecification={'SSEEnabled': True},
    PointInTimeRecoverySpecification={'PointInTimeRecoveryEnabled': True},
    TimeToLiveSpecification={'AttributeName': 'expires_at_epoch', 'Enabled': True},
))
table_keys['coding'] = 'TableCoding'
# Reuse the repository's signup and login-audit trigger implementations.
r['TriggerRole']=resource('IAM::Role',AssumeRolePolicyDocument=trust('lambda.amazonaws.com'),ManagedPolicyArns=['arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'],Policies=[{'PolicyName':'PoolGroupsAndLoginEvents','PolicyDocument':policy([stmt(['cognito-idp:AdminAddUserToGroup'],sub('arn:${AWS::Partition}:cognito-idp:${AWS::Region}:${AWS::AccountId}:userpool/*')),stmt(['dynamodb:PutItem'],get('TableLoginEvents'))])}])
triggers={}
for key,folder in [('PreSignup','pre_signup_domain_check'),('PostConfirmation','post_confirmation_assign_viewer'),('PostAuthentication','post_auth_log_login')]:
    r[key]=resource('Lambda::Function',Runtime='python3.12',Handler='index.handler',Role=get('TriggerRole'),Timeout=10,Code={'ZipFile':(CP/f'infrastructure/modules/cognito/lambda_src/{folder}/index.py').read_text()},Environment={'Variables':{'LOGIN_EVENTS_TABLE':ref('TableLoginEvents'),'DEFAULT_GROUP':'viewer'}})
    r[key+'Permission']=resource('Lambda::Permission',Action='lambda:InvokeFunction',FunctionName=ref(key),Principal='cognito-idp.amazonaws.com',SourceAccount=ref('AWS::AccountId'))
    triggers[{'PreSignup':'PreSignUp','PostConfirmation':'PostConfirmation','PostAuthentication':'PostAuthentication'}[key]]=get(key)
r['UserPool']=retain(resource('Cognito::UserPool',UserPoolName=PREFIX,UsernameAttributes=['email'],UsernameConfiguration={'CaseSensitive':False},AutoVerifiedAttributes=['email'],Policies={'PasswordPolicy':{'MinimumLength':12,'RequireLowercase':True,'RequireUppercase':True,'RequireNumbers':True,'RequireSymbols':True,'TemporaryPasswordValidityDays':7}},AdminCreateUserConfig={'AllowAdminCreateUserOnly':False,'InviteMessageTemplate':{'EmailSubject':'CK Agentic Platform administrator account','EmailMessage':'Your CK Agentic Platform account is ready. Sign in at '+SITE+'/ with username {username} and temporary password {####}. You will be asked to set a new password.','SMSMessage':'Your username is {username} and temporary password is {####}.'}},AccountRecoverySetting={'RecoveryMechanisms':[{'Name':'verified_email','Priority':1}]},LambdaConfig=triggers,Schema=[{'Name':'email','AttributeDataType':'String','Required':True,'Mutable':True},{'Name':'name','AttributeDataType':'String','Required':False,'Mutable':True}]))
r['UserPool']['DependsOn']=[key+'Permission' for key in ['PreSignup','PostConfirmation','PostAuthentication']]
r['UserClient']=resource('Cognito::UserPoolClient',UserPoolId=ref('UserPool'),ClientName='web',GenerateSecret=False,ExplicitAuthFlows=['ALLOW_USER_SRP_AUTH','ALLOW_REFRESH_TOKEN_AUTH','ALLOW_USER_PASSWORD_AUTH'],PreventUserExistenceErrors='ENABLED',EnableTokenRevocation=True,AccessTokenValidity=1,IdTokenValidity=1,RefreshTokenValidity=30,SupportedIdentityProviders=['COGNITO'])
for group in ['admin','operator','viewer']:r[group.title()+'Group']=resource('Cognito::UserPoolGroup',UserPoolId=ref('UserPool'),GroupName=group)
outputs={name:output(value) for name,value in {'VpcId':ref('Vpc'),'PublicSubnets':{'Fn::Join':[',',[ref('PublicSubnet0'),ref('PublicSubnet1')]]},'PrivateSubnets':{'Fn::Join':[',',[ref('PrivateSubnet0'),ref('PrivateSubnet1')]]},'TaskSecurityGroup':ref('TaskSg'),'AlbSecurityGroup':ref('AlbSg'),'LinkSecurityGroup':ref('LinkSg'),'RepositoryUri':get('Repository','RepositoryUri'),'DatabaseHost':get('Database','Endpoint.Address'),'DatabaseSecretArn':ref('DatabaseSecret'),'SigningSecretArn':ref('SigningSecret'),'LangfuseSigningSecretArn':ref('LangfuseSigningSecret'),'LitellmSigningSecretArn':ref('LitellmSigningSecret'),'ArtifactsBucket':ref('Artifacts'),'UserPoolId':ref('UserPool'),'UserClientId':ref('UserClient')}.items()}
write('core.json',{'AWSTemplateFormatVersion':'2010-09-09','Description':'CK Agentic Platform backend data, authentication, networking and image repository','Resources':r,'Outputs':outputs})
write('table-environment.json',env_tables)
print(f'Generated core stack: {len(r)} resources, {len(table_keys)+1} DynamoDB tables.')

# Runtime stack is separate so durable data can be provisioned while the image builds.
params={name:{'Type': 'String'} for name in ['VpcId','PublicSubnets','PrivateSubnets','TaskSecurityGroup','AlbSecurityGroup','LinkSecurityGroup','DatabaseHost','DatabaseSecretArn','SigningSecretArn','LangfuseSigningSecretArn','LitellmSigningSecretArn','ArtifactsBucket','UserPoolId','UserClientId','ImageUri']}
params['DeploymentStateMachineArn']={'Type':'String','Default':''}
params['BuildPeerDeploymentIds']={'Type':'String','Default':'','AllowedPattern':'^[A-Za-z0-9,-]*$','Description':'Output build_peer_deployment_ids of pipeline/. The API starts no catalog or customer build while a live gateway or foundation is missing here'}
# Governed regions: where guardrail and Automated Reasoning writes are allowed. Defaults to the configured
# GOVERN_AWS_REGION (below). It may differ from the stack region, so the bedrock write policies bound
# aws:RequestedRegion with this list instead of AWS::Region. An explicit allowlist, never a wildcard.
GOVERNED_REGION='us-east-1'
params['SecureGovernedRegions']={'Type':'CommaDelimitedList','Default':GOVERNED_REGION,'Description':'Regions where Bedrock guardrail and Automated Reasoning writes are allowed. Must include the configured GOVERN_AWS_REGION'}
GOVERNED=ref('SecureGovernedRegions')
# Exact-ARN grants for the Secure integration adapters. Empty by default = no grant. Each list is
# supplied per managed gateway from the registry/inventory; nothing here widens the role to every secret.
for name, text in [
    ('SecureGatewaySecretArns','Secrets Manager ARNs (full, with suffix) the integration adapters may read: each managed gateway master key and Langfuse project key secret'),
    ('SecureConfigParameterArns','SSM parameter ARNs the integration adapters may read to reconcile desired config revision'),
    ('SecureRolloutParameterArns','SSM parameter ARNs a future approved rollout may write. Leave empty until the rollout lane ships'),
    ('SecureRolloutServiceArns','ECS service ARNs a future approved rollout may update. Leave empty until the rollout lane ships'),
    ('SecurePrivateGatewayZoneArns','Private Route 53 hosted-zone ARNs approved for Secure gateway discovery. Empty disables private DNS inventory access'),
]:
    params[name]={'Type':'CommaDelimitedList','Default':'','Description':text}
# Secure T09 durable validation jobs. The worker is a Lambda container image: nothing is created for it until
# an image URI is supplied (SecureWorkerImageUri), and the API refuses new runs (503 worker_not_configured)
# until then. The queue and DLQ always exist, so the API can be deployed first.
params['SecureWorkerImageUri']={'Type':'String','Default':'','Description':'ECR image URI of the Secure validation worker (backend/Dockerfile.secure-worker). Empty = no worker, no job runs'}
params['SecureWorkerGatewayInference']={'Type':'String','Default':'false','AllowedValues':['true','false'],'Description':'Opt in to validation runs that send real requests through a registered gateway with the requester\'s scoped virtual key (job kind validation:gateway_inference). Adds the key-reference read/delete grants and enables the API admission'}
params['SecureWorkerLangfuseSecretArns']={'Type':'CommaDelimitedList','Default':'','Description':'Full ARNs of the Langfuse PROJECT key secrets the worker may read to record scores. Never a gateway master key secret. Empty = no score recording'}
params['CodingPilotEnabled'] = {'Type': 'String', 'Default': 'false', 'AllowedValues': ['true', 'false']}
params['CodingPauseIssuance'] = {'Type': 'String', 'Default': 'false', 'AllowedValues': ['true', 'false'], 'Description': 'Pause coding enrollment and session issuance while keeping pilot evidence and revocation available'}
coding_parameter_env = {
    'CodingPilotTenant': ('CODING_PILOT_TENANT', 'Server-selected tenant of the Agentic Coding pilot'),
    'CodingPilotSubjects': ('CODING_PILOT_SUBJECTS', 'Comma-separated Cognito subject IDs authorized for the pilot'),
    'CodingGatewayIntegrationId': ('CK_CODING_GATEWAY_INTEGRATION_ID', 'Secure registry integration ID approved for the pilot'),
    'CodingCodexGatewayIntegrationId': ('CK_CODING_CODEX_GATEWAY_INTEGRATION_ID', 'Optional approved Codex integration ID for a gateway that serves Responses'),
    'CodingRequireProtectedGateway': ('CK_CODING_REQUIRE_PROTECTED_GATEWAY', 'Require live protected gateway evidence for Claude and Codex coding sessions'),
    'CodingClaudeModels': ('CK_CODING_CLAUDE_MODELS', 'Comma-separated Claude model aliases on that gateway'),
    'CodingCodexModels': ('CK_CODING_CODEX_MODELS', 'Comma-separated Codex model aliases on that gateway'),
    'CodingKeyMaxBudgetUsd': ('CK_CODING_KEY_MAX_BUDGET_USD', 'Maximum USD budget for each pilot session credential'),
    'CodingKeyTtl': ('CK_CODING_KEY_TTL', 'Lifetime of a pilot session credential'),
    'CodingKeyRpm': ('CK_CODING_KEY_RPM', 'Request quota per minute for each pilot session credential'),
    'CodingKeyTpm': ('CK_CODING_KEY_TPM', 'Token quota per minute for each pilot session credential'),
    'CodingMcpApiBaseUrl': ('CK_CODING_MCP_API_BASE_URL', 'Operator-verified HTTPS API base through /api/v1 for pilot MCP clients'),
    'CodingKiroRegion': ('CK_CODING_KIRO_REGION', 'Region of the pilot Kiro Enterprise Management profile'),
    'CodingKiroProfileId': ('CK_CODING_KIRO_PROFILE_ID', 'Kiro Enterprise Management profile ID to observe'),
    'CodingGitHubRepository': ('CK_CODING_GITHUB_REPOSITORY', 'Exact owner/repository approved to receive pilot draft pull requests'),
    'CodingGitHubSecretArn': ('CK_CODING_GITHUB_SECRET_ARN', 'Exact Secrets Manager ARN for the scoped GitHub pilot token'),
}
for name, (_, description) in coding_parameter_env.items():
    params[name] = {'Type': 'String', 'Default': '', 'Description': description}
params['CodingRequireProtectedGateway'].update(Default='false', AllowedValues=['true', 'false'])
params['CodingDecisionLogGroups'] = {
    'Type': 'String', 'Default': '',
    'Description': 'Approved JSON map of Secure integration IDs to gateway CloudWatch log group ARNs',
}
params['CodingDecisionCursorSecretArn'] = {
    'Type': 'String', 'Default': '',
    'Description': 'Secrets Manager ARN for the shared protected decision pagination signing secret',
}
params['CodingKeyTtl'].update(Default='1h', AllowedValues=['1h', '1d'])
# ECS requires string environment values. The gateway also validates each bound at startup.
params['CodingKeyRpm'].update(Default='60', AllowedPattern=r'(?:[1-9][0-9]{0,3}|10000)')
params['CodingKeyTpm'].update(Default='100000', AllowedPattern=r'(?:[1-9][0-9]{0,6}|10000000)')
params['CodingKiroRegion']['AllowedValues'] = ['', 'us-east-1', 'eu-central-1']
has=lambda n:{'Fn::Not':[{'Fn::Equals':[{'Fn::Join':['',ref(n)]},'']}]}
conditions={'HasSecureSecrets':has('SecureGatewaySecretArns'),'HasSecureConfigParams':has('SecureConfigParameterArns'),'HasSecureRolloutParams':has('SecureRolloutParameterArns'),'HasSecureRolloutServices':has('SecureRolloutServiceArns')}
conditions['HasSecureWorker']={'Fn::Not':[{'Fn::Equals':[ref('SecureWorkerImageUri'),'']}]}
conditions['HasSecureWorkerLangfuse']=has('SecureWorkerLangfuseSecretArns')
conditions['HasSecureGatewayInference']={'Fn::Equals':[ref('SecureWorkerGatewayInference'),'true']}
conditions['HasSecureReads']={'Fn::Or':[{'Condition':'HasSecureSecrets'},{'Condition':'HasSecureConfigParams'}]}
conditions['HasSecureRollout']={'Fn::Or':[{'Condition':'HasSecureRolloutParams'},{'Condition':'HasSecureRolloutServices'}]}
conditions['HasSecurePrivateGatewayZones']=has('SecurePrivateGatewayZoneArns')
conditions['HasCodingPilot'] = {'Fn::And': [
    {'Fn::Equals': [ref('CodingPilotEnabled'), 'true']},
    *[{'Fn::Not': [{'Fn::Equals': [ref(name), '']}]}
      for name in ('CodingPilotTenant', 'CodingPilotSubjects')],
]}
conditions['HasCodingProtectedGateway'] = {'Fn::Equals': [ref('CodingRequireProtectedGateway'), 'true']}
conditions['HasCodingDecisionEvidence'] = {'Fn::And': [
    {'Condition': 'HasCodingProtectedGateway'},
    *[{'Fn::Not': [{'Fn::Equals': [ref(name), '']}]}
      for name in ('CodingDecisionLogGroups', 'CodingDecisionCursorSecretArn')],
]}
conditions['HasCodingMcp'] = {'Fn::And': [
    {'Condition': 'HasCodingPilot'},
    {'Fn::Not': [{'Fn::Equals': [ref('CodingMcpApiBaseUrl'), '']}]},
]}
conditions['HasCodingKiroReadback'] = {'Fn::And': [
    {'Condition': 'HasCodingPilot'},
    *[{'Fn::Not': [{'Fn::Equals': [ref(name), '']}]}
      for name in ('CodingKiroRegion', 'CodingKiroProfileId')],
]}
conditions['HasCodingGitHub'] = {'Fn::And': [
    {'Condition': 'HasCodingMcp'},
    *[{'Fn::Not': [{'Fn::Equals': [ref(name), '']}]}
      for name in ('CodingGitHubRepository', 'CodingGitHubSecretArn')],
]}
NO=ref('AWS::NoValue')
iff=lambda cond,then:{'Fn::If':[cond,then,NO]}
split=lambda n:{'Fn::Split':[',',ref(n)]}
r={}
r['Cluster']=resource('ECS::Cluster',ClusterName=PREFIX,ClusterSettings=[{'Name':'containerInsights','Value':'enabled'}])
r['Logs']=resource('Logs::LogGroup',LogGroupName='/ecs/'+PREFIX,RetentionInDays=14)
secret_arns=[ref('DatabaseSecretArn'),ref('SigningSecretArn'),ref('LangfuseSigningSecretArn'),ref('LitellmSigningSecretArn')]
secret_arns.append(iff('HasCodingDecisionEvidence', ref('CodingDecisionCursorSecretArn')))
r['ExecutionRole']=resource('IAM::Role',AssumeRolePolicyDocument=trust('ecs-tasks.amazonaws.com'),ManagedPolicyArns=['arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy'],Policies=[{'PolicyName':'RuntimeSecrets','PolicyDocument':policy([stmt(['secretsmanager:GetSecretValue'],secret_arns)])}])
read_actions=['bedrock:List*','bedrock:Get*','bedrock:InvokeModel','bedrock:InvokeModelWithResponseStream','bedrock:ApplyGuardrail','bedrock-agentcore:List*','bedrock-agentcore:Get*','cloudwatch:Get*','cloudwatch:List*','cloudwatch:Describe*','logs:Describe*','logs:FilterLogEvents','logs:GetLogEvents','cloudtrail:LookupEvents','cloudtrail:List*','cloudtrail:Get*','ce:Get*','ce:List*','ec2:Describe*','ecs:List*','ecs:Describe*','sagemaker:List*','sagemaker:Describe*','servicequotas:List*','servicequotas:Get*','iam:List*','iam:Get*','config:Describe*','config:Get*','guardduty:List*','guardduty:Get*','securityhub:Describe*','securityhub:Get*','securityhub:List*','access-analyzer:List*','access-analyzer:Get*','sts:GetCallerIdentity','tag:GetResources','tag:GetTagKeys','backup:List*','backup:Describe*','macie2:List*','macie2:Get*','xray:Get*','xray:BatchGet*']
r['TaskRole']=resource('IAM::Role',AssumeRolePolicyDocument=trust('ecs-tasks.amazonaws.com'),Policies=[{'PolicyName':'ControlPlaneStores','PolicyDocument':policy([stmt(['dynamodb:GetItem','dynamodb:PutItem','dynamodb:UpdateItem','dynamodb:DeleteItem','dynamodb:Query','dynamodb:Scan','dynamodb:BatchGetItem','dynamodb:BatchWriteItem','dynamodb:DescribeTable'],[sub('arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/ck-agentic-platform-*')]),stmt(['s3:ListBucket','s3:GetBucketLocation'],sub('arn:${AWS::Partition}:s3:::${ArtifactsBucket}')),stmt(['s3:GetObject','s3:PutObject','s3:DeleteObject'],sub('arn:${AWS::Partition}:s3:::${ArtifactsBucket}/*'))])},{'PolicyName':'GovernanceReadsAndInference','PolicyDocument':policy([stmt(read_actions),{**stmt(['cloudwatch:PutMetricData']),'Condition':{'StringLike':{'cloudwatch:namespace':'AVA/*'}}}])}])
# The shared store policy supplies the other transaction actions. Keep the additional grant on this table.
r['TaskRole']['Properties']['Policies'].append(iff('HasCodingPilot', {
    'PolicyName': 'CodingPilotTransactions',
    'PolicyDocument': policy([stmt(
        ['dynamodb:ConditionCheckItem'],
        sub('arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/' + coding_table_name),
    )]),
}))
r['TaskRole']['Properties']['Policies'].append(iff('HasCodingKiroReadback', {
    'PolicyName': 'CodingKiroEnterpriseReadback',
    'PolicyDocument': policy([{
        **stmt(['q:ListEnterpriseManagementResources']),
        'Condition': {'StringEquals': {'aws:RequestedRegion': ref('CodingKiroRegion')}},
    }]),
}))
r['TaskRole']['Properties']['Policies'].append(iff('HasCodingGitHub', {
    'PolicyName': 'CodingGitHubPilotSecret',
    'PolicyDocument': policy([stmt(['secretsmanager:GetSecretValue'], ref('CodingGitHubSecretArn'))]),
}))
# Guardrail CRUD is exposed to authenticated operators by the backend. Creation has no existing guardrail
# ARN; limit it to the governed regions (not the stack region, which may differ). Subsequent writes target
# guardrails in this account only, in a governed region: the ARN's region segment is a wildcard bounded by
# the same aws:RequestedRegion allowlist, because a CommaDelimitedList cannot be expanded into ARNs.
GOVERNED_ONLY={'StringEquals':{'aws:RequestedRegion':GOVERNED}}
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'BedrockGuardrailManagement','PolicyDocument':policy([
    {**stmt(['bedrock:CreateGuardrail']), 'Condition':GOVERNED_ONLY},
    {**stmt(['bedrock:UpdateGuardrail','bedrock:CreateGuardrailVersion','bedrock:DeleteGuardrail'], sub('arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:guardrail/*')), 'Condition':GOVERNED_ONLY}
])})
# The API can deliver only platform deployment archives and invoke this pipeline.
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'InfrastructureDeploymentPipeline','PolicyDocument':policy([
    stmt(['s3:CreateBucket','s3:GetBucketLocation','s3:ListBucket','s3:PutBucketPublicAccessBlock','s3:PutEncryptionConfiguration','s3:PutBucketVersioning','s3:DeleteBucket'], 'arn:aws:s3:::fsi-*'),
    stmt(['s3:GetObject','s3:PutObject','s3:DeleteObject'], 'arn:aws:s3:::fsi-*/*'),
    stmt(['states:StartExecution'], sub('arn:${AWS::Partition}:states:${AWS::Region}:${AWS::AccountId}:stateMachine:ck-agentic-platform-deployment')),
    stmt(['states:DescribeExecution','states:GetExecutionHistory','states:StopExecution'], sub('arn:${AWS::Partition}:states:${AWS::Region}:${AWS::AccountId}:execution:ck-agentic-platform-deployment:*')),
    stmt(['codebuild:BatchGetBuilds'], sub('arn:${AWS::Partition}:codebuild:${AWS::Region}:${AWS::AccountId}:build/ck-agentic-platform-deployment:*')),
    stmt(['logs:GetLogEvents','logs:FilterLogEvents','logs:DescribeLogStreams'], sub('arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/aws/codebuild/ck-agentic-platform-deployment:*')),
    stmt(['secretsmanager:GetSecretValue','secretsmanager:DescribeSecret'], sub('arn:${AWS::Partition}:secretsmanager:*:${AWS::AccountId}:secret:fdn-*-langfuse*')),
    stmt(['secretsmanager:GetSecretValue','secretsmanager:DescribeSecret'], sub('arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:ck-gw-litellm-*-secrets-*')),
    stmt(['ssm:GetParameter','ssm:PutParameter'], sub('arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter/ck-gw/dev/litellm/config.yaml')),
    stmt(['ecs:UpdateService'], sub('arn:${AWS::Partition}:ecs:${AWS::Region}:${AWS::AccountId}:service/ck-gw-litellm-*/ck-gw-litellm-*-litellm'))
])})
# Secure integration adapters. Read credentials and config rollout are separate policies. Discovery
# needs only the tag-inventory chain (tag:GetResources and ecs:Describe* are already granted above).
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'SecureIntegrationDiscovery','PolicyDocument':policy([
    stmt(['cloudfront:GetDistribution'], sub('arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/*')),
    stmt(['elasticloadbalancing:DescribeTargetGroups','elasticloadbalancing:DescribeLoadBalancers'], '*'),
])})
r['TaskRole']['Properties']['Policies'].append(iff('HasSecurePrivateGatewayZones', {
    'PolicyName':'SecurePrivateGatewayDiscovery','PolicyDocument':policy([
        stmt(['route53:GetHostedZone','route53:ListResourceRecordSets'], ref('SecurePrivateGatewayZoneArns')),
        stmt(['elasticloadbalancing:DescribeListeners','elasticloadbalancing:DescribeRules'], '*'),
    ]),
}))
r['TaskRole']['Properties']['Policies'].append(iff('HasCodingProtectedGateway', {
    'PolicyName': 'CodingProtectedTargetHealth',
    'PolicyDocument': policy([{
        **stmt(['elasticloadbalancing:DescribeTargetHealth'], '*'),
        'Condition': GOVERNED_ONLY,
    }]),
}))
# Write-only secret inputs created by the backend (lane B, secure/secrets.py). Fixed namespace and
# tags on purpose: the backend constant SECRET_NAME_PREFIX is `ck-secure-input/`. Create/tag only
# with the managed-by tag and the three allowed tag keys; read only secrets carrying that tag.
# No Put/Update/Delete/Rotate/List/BatchGet: a stored input is immutable. DescribeSecret lets the backend verify a reference's metadata and tags before use.
INPUT_SECRETS=sub('arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:ck-secure-input/*')
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'SecureInputSecrets','PolicyDocument':policy([
    {**stmt(['secretsmanager:CreateSecret','secretsmanager:TagResource'], INPUT_SECRETS),'Condition':{'StringEquals':{'aws:RequestTag/ck-secure:managed-by':'control-plane'},'ForAllValues:StringEquals':{'aws:TagKeys':['ck-secure:kind','ck-secure:managed-by','ck-secure:owner']}}},
    {**stmt(['secretsmanager:GetSecretValue','secretsmanager:DescribeSecret'], INPUT_SECRETS),'Condition':{'StringEquals':{'aws:ResourceTag/ck-secure:managed-by':'control-plane'}}},
])})
# Automated Reasoning authoring (lane F, services/guardrail_tools_service.py), contract confirmed by F and
# checked against the AWS machine-readable service reference for `bedrock` (2026-12-23):
#  * create sends tags managed-by=control-plane, ck:owner=secure-guardrails,
#    ck:purpose=automated-reasoning-authoring (constants) and ck:requested-by=<principal> (any value);
#    aws:TagKeys is exactly those four. CreateAutomatedReasoningPolicy supports no resource type (`*`) and
#    the action conditions aws:RequestTag/${TagKey} and aws:TagKeys; its dependent action bedrock:TagResource
#    (operation table) takes the same conditions and is limited to automated-reasoning-policy ARNs.
#  * StartAutomatedReasoningPolicyBuildWorkflow / ...TestWorkflow are resource-level on the
#    automated-reasoning-policy ARN, whose resource type supports aws:ResourceTag, so they require the three
#    constant ownership tags on the policy. The test workflow's dependent InvokeAutomatedReasoningPolicy (read)
#    gets the same limits. F also validates STS account/partition, the governed region and the three tags
#    (GetAutomatedReasoningPolicy, ListTagsForResource, sts:GetCallerIdentity: reads already granted).
#  * ARNs pin partition and account; the region segment is a wildcard bounded by the governed-region allowlist
#    (aws:RequestedRegion). Policy ids are server-generated, hence the trailing wildcard.
# Not granted: test cases, versions, update, delete, cancel, export, bearer-token calls.
AR_POLICY=sub('arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:automated-reasoning-policy/*')
AR_OWNER={'managed-by':'control-plane','ck:owner':'secure-guardrails','ck:purpose':'automated-reasoning-authoring'}
AR_TAG_KEYS=['ck:owner','ck:purpose','ck:requested-by','managed-by']
AR_REQUEST_TAGS={'StringEquals':{'aws:RequestedRegion':GOVERNED,**{f'aws:RequestTag/{k}':v for k,v in AR_OWNER.items()}},'Null':{'aws:RequestTag/ck:requested-by':'false'},'ForAllValues:StringEquals':{'aws:TagKeys':AR_TAG_KEYS}}
AR_OWNED={'StringEquals':{'aws:RequestedRegion':GOVERNED,**{f'aws:ResourceTag/{k}':v for k,v in AR_OWNER.items()}}}
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'BedrockAutomatedReasoningAuthoring','PolicyDocument':policy([
    {**stmt(['bedrock:CreateAutomatedReasoningPolicy']),'Condition':AR_REQUEST_TAGS},
    {**stmt(['bedrock:TagResource'], AR_POLICY),'Condition':AR_REQUEST_TAGS},
    {**stmt(['bedrock:StartAutomatedReasoningPolicyBuildWorkflow'], AR_POLICY),'Condition':AR_OWNED},
    {**stmt(['bedrock:StartAutomatedReasoningPolicyTestWorkflow','bedrock:InvokeAutomatedReasoningPolicy'], AR_POLICY),'Condition':AR_OWNED},
])})
# Gateway model-availability probe (secure/gateway.py `bedrock_access`). Per the AWS Service
# Authorization Reference, bedrock:GetFoundationModelAvailability has no resource type and no
# condition key, so `*` is the only possible scope. Read-only; it never accepts a marketplace
# agreement. The older `bedrock:Get*` statement already covers it; this keeps the dependency
# explicit if that statement is ever narrowed. The per-binding SSM config read needs no new
# statement: its exact ARNs go in SecureConfigParameterArns (SecureIntegrationReadAdapters).
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'SecureGatewayModelAvailability','PolicyDocument':policy([
    stmt(['bedrock:GetFoundationModelAvailability'], '*'),
])})
r['TaskRole']['Properties']['Policies'].append(iff('HasSecureReads',{'PolicyName':'SecureIntegrationReadAdapters','PolicyDocument':policy([
    iff('HasSecureSecrets', stmt(['secretsmanager:GetSecretValue','secretsmanager:DescribeSecret'], ref('SecureGatewaySecretArns'))),
    iff('HasSecureConfigParams', stmt(['ssm:GetParameter'], ref('SecureConfigParameterArns'))),
])}))
r['TaskRole']['Properties']['Policies'].append(iff('HasSecureRollout',{'PolicyName':'SecureIntegrationConfigRollout','PolicyDocument':policy([
    iff('HasSecureRolloutParams', stmt(['ssm:PutParameter'], ref('SecureRolloutParameterArns'))),
    iff('HasSecureRolloutServices', stmt(['ecs:UpdateService'], ref('SecureRolloutServiceArns'))),
])}))
# ---- Secure T09: durable validation jobs (secure/jobs.py, secure/worker.py) ----
# Queue carries a job id and nothing else (secure.worker.parse_message refuses any other body). Visibility 1800 s is
# 6x the 300 s function timeout, so a redelivery never overlaps a live worker's lease (330 s). maxReceiveCount 3
# equals the job's max_attempts. Both queues are SSE and refuse non-TLS. The DLQ is kept (14 days) as evidence.
# The DLQ is NOT an event source: the maintenance function polls it, so it adds no concurrency demand.
#
# CONCURRENCY BUDGET (documented, and pinned by tests/test_secure_validation_iac.py):
#   SecureWorker       reserved 2  == the jobs mapping's MaximumConcurrency 2  (SQS never polls a job it cannot run, so a
#                                      throttled invocation cannot inflate a receive count and dead-letter a healthy job)
#   SecureMaintenance  reserved 1  (one schedule, 5-minute rate, 240 s timeout: it never overlaps itself and can never
#                                      take a slot from the jobs function)
#   total reserved 3. The account's unreserved pool must stay >= 100; nothing else here reserves concurrency.
JOBS_Q=sub('arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:'+PREFIX+'-secure-jobs')
r['SecureJobsDlq']=retain(resource('SQS::Queue',QueueName=PREFIX+'-secure-jobs-dlq',MessageRetentionPeriod=1209600,VisibilityTimeout=300,SqsManagedSseEnabled=True))
r['SecureJobsQueue']=resource('SQS::Queue',QueueName=PREFIX+'-secure-jobs',MessageRetentionPeriod=345600,VisibilityTimeout=1800,ReceiveMessageWaitTimeSeconds=20,SqsManagedSseEnabled=True,RedrivePolicy={'deadLetterTargetArn':get('SecureJobsDlq'),'maxReceiveCount':3})
for _q in ('SecureJobsQueue','SecureJobsDlq'):
    r[_q+'Policy']=resource('SQS::QueuePolicy',Queues=[ref(_q)],PolicyDocument=policy([{'Effect':'Deny','Principal':'*','Action':'sqs:*','Resource':get(_q),'Condition':{'Bool':{'aws:SecureTransport':'false'}}}]))
# The API only enqueues. It cannot receive, delete or purge.
r['TaskRole']['Properties']['Policies'].append({'PolicyName':'SecureJobsEnqueue','PolicyDocument':policy([stmt(['sqs:SendMessage'],get('SecureJobsQueue'))])})
# Gateway inference key references (secure/gateway_keys.py): staged by the API under `ck-secure-input/` (CreateSecret/TagResource,
# Get/Describe are already granted by SecureInputSecrets). The API additionally needs DeleteSecret ONLY to remove a reference it
# staged but could not ledger. Only this kind's prefix, only secrets carrying the managed-by tag, only when the capability is on.
KEY_REFS=sub('arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:ck-secure-input/secure-gateway-inference-key/*')
KEY_TAGGED={'StringEquals':{'aws:ResourceTag/ck-secure:managed-by':'control-plane','aws:ResourceTag/ck-secure:kind':'secure-gateway-inference-key'}}
r['TaskRole']['Properties']['Policies'].append(iff('HasSecureGatewayInference',{'PolicyName':'SecureGatewayKeyRefCleanup','PolicyDocument':policy([{**stmt(['secretsmanager:DeleteSecret'],KEY_REFS),'Condition':KEY_TAGGED}])}))
JOBS_PREFIX=sub('arn:${AWS::Partition}:s3:::${ArtifactsBucket}/secure-jobs/datasets/*')
tbl=lambda suffix: sub('arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/'+PREFIX+'-'+suffix)
cleanup_policy={'PolicyName':'SecureTempDraftCleanup','PolicyDocument':policy([
    # The ledger lives in the guardrails table (Scan with a pk filter, then PutItem per row). IAM cannot restrict
    # DeleteGuardrail to the `ck-tmp-` name, so that limit is enforced in code: only guardrails named by a ledger row are deleted.
    stmt(['dynamodb:Scan','dynamodb:GetItem','dynamodb:PutItem'],tbl('guardrails')),
    {**stmt(['bedrock:ListGuardrails']),'Condition':GOVERNED_ONLY},
    {**stmt(['bedrock:GetGuardrail','bedrock:DeleteGuardrail'],sub('arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:guardrail/*')),'Condition':GOVERNED_ONLY}])}
logs_policy=lambda group:{'PolicyName':'SecureWorkerLogs','PolicyDocument':policy([stmt(['logs:CreateLogStream','logs:PutLogEvents'],{'Fn::Sub':'${'+group+'.Arn}:*'})])}
worker_policies=[
    # The jobs function receives from the jobs queue only. It never sends and never touches the DLQ.
    {'PolicyName':'SecureJobsQueue','PolicyDocument':policy([stmt(['sqs:ReceiveMessage','sqs:DeleteMessage','sqs:GetQueueAttributes'],get('SecureJobsQueue'))])},
    # Exact tables, item-level actions only: no Scan, no batch, no table administration.
    {'PolicyName':'SecureJobsOperationsStore','PolicyDocument':policy([stmt(['dynamodb:GetItem','dynamodb:PutItem','dynamodb:UpdateItem','dynamodb:DeleteItem','dynamodb:Query'],tbl('secure-operations'))])},
    {'PolicyName':'SecureJobsRegistryRead','PolicyDocument':policy([stmt(['dynamodb:GetItem','dynamodb:Query'],tbl('secure-integrations'))])},
    {'PolicyName':'SecureJobsAudit','PolicyDocument':policy([stmt(['dynamodb:PutItem'],tbl('govern-audit'))])},
    # Re-proving the approval before a provider call (secure.commands.verify_executed): read the approval row, scan the policies. Read only.
    {'PolicyName':'SecureJobsApprovalCheck','PolicyDocument':policy([stmt(['dynamodb:GetItem'],tbl('approval-requests')),stmt(['dynamodb:Scan'],tbl('approval-policies'))])},
    # Read only, and only the dataset prefix the API writes. Objects are SSE-AES256 under the bucket default.
    {'PolicyName':'SecureJobsPayloads','PolicyDocument':policy([stmt(['s3:GetObject'],JOBS_PREFIX)])},
    {'PolicyName':'SecureJobsGuardrailRuntime','PolicyDocument':policy([{**stmt(['bedrock:ApplyGuardrail'],sub('arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:guardrail/*')),'Condition':GOVERNED_ONLY}])},
    # Langfuse PROJECT keys only, by exact ARN. The gateway master key secrets are never granted here.
    iff('HasSecureWorkerLangfuse',{'PolicyName':'SecureJobsLangfuseScores','PolicyDocument':policy([stmt(['secretsmanager:GetSecretValue'],ref('SecureWorkerLangfuseSecretArns'))])}),
    # The actor's own scoped key reference for a gateway inference run: read-only, this kind's prefix, tagged secrets only.
    # No master-key secret, no gateway admin credential, no other staged input.
    iff('HasSecureGatewayInference',{'PolicyName':'SecureJobsGatewayKeyRead','PolicyDocument':policy([{**stmt(['secretsmanager:GetSecretValue','secretsmanager:DescribeSecret'],KEY_REFS),'Condition':KEY_TAGGED}])}),
    logs_policy('SecureWorkerLogs'),
]
maintenance_policies=[
    {'PolicyName':'SecureMaintenanceQueues','PolicyDocument':policy([stmt(['sqs:ReceiveMessage','sqs:DeleteMessage','sqs:GetQueueAttributes'],get('SecureJobsDlq')),stmt(['sqs:SendMessage'],get('SecureJobsQueue'))])},
    {'PolicyName':'SecureJobsOperationsStore','PolicyDocument':policy([stmt(['dynamodb:GetItem','dynamodb:PutItem','dynamodb:UpdateItem','dynamodb:DeleteItem','dynamodb:Query'],tbl('secure-operations'))])},
    cleanup_policy,
    # Deleting a key reference nobody can use any more: this kind's prefix, tagged secrets only.
    iff('HasSecureGatewayInference',{'PolicyName':'SecureMaintenanceKeyRefCleanup','PolicyDocument':policy([{**stmt(['secretsmanager:DeleteSecret'],KEY_REFS),'Condition':KEY_TAGGED}])}),
    logs_policy('SecureMaintenanceLogs'),
]
for _name,_fn in (('SecureWorker','secure-worker'),('SecureMaintenance','secure-maintenance')):
    r[_name+'Logs']={**resource('Logs::LogGroup',LogGroupName='/aws/lambda/'+PREFIX+'-'+_fn,RetentionInDays=30),'Condition':'HasSecureWorker'}
r['SecureWorkerRole']={**resource('IAM::Role',AssumeRolePolicyDocument=trust('lambda.amazonaws.com'),Policies=worker_policies),'Condition':'HasSecureWorker'}
r['SecureMaintenanceRole']={**resource('IAM::Role',AssumeRolePolicyDocument=trust('lambda.amazonaws.com'),Policies=maintenance_policies),'Condition':'HasSecureWorker'}
GW_FLAG={'Fn::If':['HasSecureGatewayInference','true','false']}
common_env={'ENVIRONMENT':'production','USE_DEV_AUTH':'false','DEBUG':'false','GOVERN_AWS_REGION':GOVERNED_REGION,'CONTROL_PLANE_TABLE_REGION':'us-east-1','REGION_TIERS_EXPECTED':'control=us-east-1,governed=us-east-1','SECURE_JOBS_WORKER_ENABLED':'true','SECURE_JOBS_BUCKET':ref('ArtifactsBucket'),'SECURE_JOBS_QUEUE_URL':ref('SecureJobsQueue'),'SECURE_JOBS_GATEWAY_INFERENCE':GW_FLAG}
pick=lambda *keys:{k:v for k,v in env_tables.items() if k in keys}
worker_env={**pick('SECURE_OPERATIONS_TABLE_NAME','SECURE_INTEGRATIONS_TABLE_NAME','GOVERN_AUDIT_TABLE_NAME','APPROVAL_REQUESTS_TABLE_NAME','APPROVAL_POLICIES_TABLE_NAME'),**common_env}
maintenance_env={**pick('SECURE_OPERATIONS_TABLE_NAME','GUARDRAILS_TABLE_NAME'),**common_env,'SECURE_JOBS_DLQ_URL':ref('SecureJobsDlq')}
# 300 s timeout and reserved concurrency 2 (design spec section 4). No VpcConfig: Bedrock, DynamoDB, S3, SQS, Secrets Manager,
# Langfuse and the gateways are public authenticated endpoints, so the worker needs no VPC dependency.
tags=[{'Key':'managed-by','Value':'control-plane'},{'Key':'ck:owner','Value':'secure-validation'}]
r['SecureWorker']={**resource('Lambda::Function',FunctionName=PREFIX+'-secure-worker',PackageType='Image',Code={'ImageUri':ref('SecureWorkerImageUri')},ImageConfig={'Command':['secure.worker.handler']},Architectures=['x86_64'],Timeout=300,MemorySize=1024,ReservedConcurrentExecutions=2,Role=get('SecureWorkerRole'),Environment={'Variables':worker_env},Tags=tags),'Condition':'HasSecureWorker','DependsOn':'SecureWorkerLogs'}
r['SecureMaintenance']={**resource('Lambda::Function',FunctionName=PREFIX+'-secure-maintenance',PackageType='Image',Code={'ImageUri':ref('SecureWorkerImageUri')},ImageConfig={'Command':['secure.worker.maintenance_handler']},Architectures=['x86_64'],Timeout=240,MemorySize=1024,ReservedConcurrentExecutions=1,Role=get('SecureMaintenanceRole'),Environment={'Variables':maintenance_env},Tags=tags),'Condition':'HasSecureWorker','DependsOn':'SecureMaintenanceLogs'}
# Batch size 1 and ReportBatchItemFailures: one job per invocation, and a failure retries only that message. Maximum
# concurrency equals the function's reserved concurrency (see the budget above).
r['SecureWorkerJobsMapping']={**resource('Lambda::EventSourceMapping',EventSourceArn=get('SecureJobsQueue'),FunctionName=ref('SecureWorker'),BatchSize=1,Enabled=True,FunctionResponseTypes=['ReportBatchItemFailures'],ScalingConfig={'MaximumConcurrency':2}),'Condition':'HasSecureWorker'}
r['SecureMaintenanceSchedule']={**resource('Events::Rule',Name=PREFIX+'-secure-maintenance',Description='Secure validation: send unsent job messages, settle abandoned jobs, drain the DLQ, delete unusable key references, delete expired temporary guardrail drafts',ScheduleExpression='rate(5 minutes)',State='ENABLED',Targets=[{'Id':'secure-maintenance','Arn':get('SecureMaintenance'),'Input':json.dumps({'source':'aws.events','detail-type':'Scheduled Event'})}]),'Condition':'HasSecureWorker'}
r['SecureMaintenanceSchedulePermission']={**resource('Lambda::Permission',Action='lambda:InvokeFunction',FunctionName=ref('SecureMaintenance'),Principal='events.amazonaws.com',SourceArn=get('SecureMaintenanceSchedule')),'Condition':'HasSecureWorker'}
env={**env_tables,'ENVIRONMENT':'production','USE_DEV_AUTH':'false','DEBUG':'false','EXPOSE_FASTAPI_DOCS':'false','AWS_REGION':'us-east-1','AWS_DEFAULT_REGION':'us-east-1','GOVERN_AWS_REGION':GOVERNED_REGION,'CONTROL_PLANE_TABLE_REGION':'us-east-1','REGION_TIERS_EXPECTED':'control=us-east-1,governed=us-east-1','COGNITO_REGION':'us-east-1','COGNITO_USER_POOL_ID':ref('UserPoolId'),'COGNITO_CLIENT_ID':ref('UserClientId'),'DB_HOST':ref('DatabaseHost'),'CORS_ORIGINS':json.dumps([SITE]),'S3_BUCKET_NAME':ref('ArtifactsBucket'),'PROJECT_ARCHIVES_BUCKET':ref('ArtifactsBucket'),'S3_DELIVERY_BUCKET':ref('ArtifactsBucket'),'ADVPO_BUCKET':ref('ArtifactsBucket'),'SERVICE_APPROVAL_BUCKET':ref('ArtifactsBucket'),'HARNESS_AUDIT_BUCKET':ref('ArtifactsBucket'),'STATE_MACHINE_ARN':ref('DeploymentStateMachineArn'),'CONTROL_PLANE_VPC_ID':'','BUILD_PEER_DEPLOYMENT_IDS':ref('BuildPeerDeploymentIds'),'SECURE_JOBS_BUCKET':ref('ArtifactsBucket'),'SECURE_JOBS_QUEUE_URL':ref('SecureJobsQueue'),'SECURE_JOBS_WORKER_ENABLED':{'Fn::If':['HasSecureWorker','true','false']},'SECURE_JOBS_GATEWAY_INFERENCE':{'Fn::If':[ 'HasSecureGatewayInference','true','false']}}
env.update({name: ref(parameter) for parameter, (name, _) in coding_parameter_env.items()})
env['CODING_TABLE_NAME'] = {'Fn::If': ['HasCodingPilot', coding_table_name, '']}
env['CK_CODING_PILOT_ENABLED'] = {'Fn::If': ['HasCodingPilot', 'true', 'false']}
env['CK_CODING_PAUSE_ISSUANCE'] = ref('CodingPauseIssuance')
env['CK_CODING_DECISION_LOG_GROUPS'] = {
    'Fn::If': ['HasCodingDecisionEvidence', ref('CodingDecisionLogGroups'), ''],
}
r['Task']=resource('ECS::TaskDefinition',Family=PREFIX,RequiresCompatibilities=['FARGATE'],NetworkMode='awsvpc',Cpu='1024',Memory='3072',ExecutionRoleArn=get('ExecutionRole'),TaskRoleArn=get('TaskRole'),RuntimePlatform={'CpuArchitecture':'X86_64','OperatingSystemFamily':'LINUX'},ContainerDefinitions=[{'Name':'backend','Image':ref('ImageUri'),'Essential':True,'PortMappings':[{'ContainerPort':8000,'Protocol':'tcp'}],'Command':['python','/app/src/deployment_start.py'],'Environment':[{'Name':k,'Value':v} for k,v in env.items()],'Secrets':[{'Name':'DB_USERNAME','ValueFrom':{'Fn::Join':['',[ref('DatabaseSecretArn'),':username::']]}},{'Name':'DB_PASSWORD','ValueFrom':{'Fn::Join':['',[ref('DatabaseSecretArn'),':password::']]}},{'Name':'FSI_APP_SIGNING_SECRET','ValueFrom':ref('SigningSecretArn')},{'Name':'LANGFUSE_EDGE_SIGNING_SECRET','ValueFrom':ref('LangfuseSigningSecretArn')},{'Name':'LITELLM_EDGE_SIGNING_SECRET','ValueFrom':ref('LitellmSigningSecretArn')}],'LogConfiguration':{'LogDriver':'awslogs','Options':{'awslogs-group':ref('Logs'),'awslogs-region':ref('AWS::Region'),'awslogs-stream-prefix':'backend'}},'HealthCheck':{'Command':['CMD-SHELL','curl -fsS http://localhost:8000/ping || exit 1'],'Interval':30,'Timeout':5,'Retries':3,'StartPeriod':120}}])
r['Task']['Properties']['ContainerDefinitions'][0]['Secrets'].append(iff('HasCodingDecisionEvidence', {
    'Name': 'CK_CODING_DECISION_CURSOR_SECRET', 'ValueFrom': ref('CodingDecisionCursorSecretArn'),
}))
r['Alb']=resource('ElasticLoadBalancingV2::LoadBalancer',Scheme='internal',Subnets=split('PrivateSubnets'),SecurityGroups=[ref('AlbSecurityGroup')],Type='application')
r['TargetGroup']=resource('ElasticLoadBalancingV2::TargetGroup',VpcId=ref('VpcId'),Port=8000,Protocol='HTTP',TargetType='ip',HealthCheckPath='/ping',HealthCheckIntervalSeconds=30,HealthyThresholdCount=2,UnhealthyThresholdCount=3,TargetGroupAttributes=[{'Key':'deregistration_delay.timeout_seconds','Value':'30'}])
r['Listener']=resource('ElasticLoadBalancingV2::Listener',LoadBalancerArn=ref('Alb'),Port=80,Protocol='HTTP',DefaultActions=[{'Type':'forward','TargetGroupArn':ref('TargetGroup')}])
r['Service']={**resource('ECS::Service',Cluster=ref('Cluster'),ServiceName='backend',TaskDefinition=ref('Task'),DesiredCount=1,LaunchType='FARGATE',EnableExecuteCommand=True,HealthCheckGracePeriodSeconds=180,DeploymentConfiguration={'DeploymentCircuitBreaker':{'Enable':True,'Rollback':True},'MinimumHealthyPercent':100,'MaximumPercent':200},NetworkConfiguration={'AwsvpcConfiguration':{'AssignPublicIp':'ENABLED','Subnets':split('PublicSubnets'),'SecurityGroups':[ref('TaskSecurityGroup')]}},LoadBalancers=[{'TargetGroupArn':ref('TargetGroup'),'ContainerName':'backend','ContainerPort':8000}]),'DependsOn':'Listener'}
r['HttpApi']=resource('ApiGatewayV2::Api',Name=PREFIX,ProtocolType='HTTP')
r['ApiLink']=resource('ApiGatewayV2::VpcLink',Name=PREFIX,SubnetIds=split('PrivateSubnets'),SecurityGroupIds=[ref('LinkSecurityGroup')])
r['ApiIntegration']=resource('ApiGatewayV2::Integration',ApiId=ref('HttpApi'),IntegrationType='HTTP_PROXY',IntegrationMethod='ANY',IntegrationUri=ref('Listener'),ConnectionType='VPC_LINK',ConnectionId=ref('ApiLink'),PayloadFormatVersion='1.0',RequestParameters={'overwrite:path':'$request.path'},TimeoutInMillis=30000)
r['JwtAuthorizer']=resource('ApiGatewayV2::Authorizer',ApiId=ref('HttpApi'),Name='Cognito',AuthorizerType='JWT',IdentitySource=['$request.header.Authorization'],JwtConfiguration={'Audience':[ref('UserClientId')],'Issuer':sub('https://cognito-idp.${AWS::Region}.amazonaws.com/${UserPoolId}')})
r['ProtectedApiRoute']=resource('ApiGatewayV2::Route',ApiId=ref('HttpApi'),RouteKey='ANY /api/{proxy+}',AuthorizationType='JWT',AuthorizerId=ref('JwtAuthorizer'),Target={'Fn::Join':['/',['integrations',ref('ApiIntegration')]]})
r['PublicPingRoute']=resource('ApiGatewayV2::Route',ApiId=ref('HttpApi'),RouteKey='GET /api/v1/ping',AuthorizationType='NONE',Target={'Fn::Join':['/',['integrations',ref('ApiIntegration')]]})
# These connector operations verify a one-time code or device bearer in the backend.
# All human routes continue to use the protected proxy with Cognito JWT authorization.
for action, path in (
    ('Exchange', 'enrollments/exchange'),
    ('Heartbeat', 'devices/{device_id}/heartbeat'),
    ('Session', 'sessions'),
    ('Close', 'sessions/{session_id}/close'),
):
    route = resource(
        'ApiGatewayV2::Route',
        ApiId=ref('HttpApi'),
        RouteKey=f'POST /api/v1/govern/coding/{path}',
        AuthorizationType='NONE',
        Target={'Fn::Join': ['/', ['integrations', ref('ApiIntegration')]]},
    )
    r[f'Coding{action}Route'] = {**route, 'Condition': 'HasCodingPilot'}
r['CodingMcpRoute'] = {
    **resource(
        'ApiGatewayV2::Route', ApiId=ref('HttpApi'),
        RouteKey='POST /api/v1/govern/coding/sessions/{session_id}/mcp',
        AuthorizationType='NONE',
        Target={'Fn::Join': ['/', ['integrations', ref('ApiIntegration')]]},
    ),
    'Condition': 'HasCodingMcp',
}
# Stateless MCP accepts only POST. Let the backend return 405 to GET and DELETE.
for method in ('GET', 'DELETE'):
    route = resource(
        'ApiGatewayV2::Route', ApiId=ref('HttpApi'),
        RouteKey=f'{method} /api/v1/govern/coding/sessions/{{session_id}}/mcp',
        AuthorizationType='NONE',
        Target={'Fn::Join': ['/', ['integrations', ref('ApiIntegration')]]},
    )
    r[f'CodingMcp{method.title()}Route'] = {**route, 'Condition': 'HasCodingMcp'}
r['Stage']=resource('ApiGatewayV2::Stage',ApiId=ref('HttpApi'),StageName='$default',AutoDeploy=True,DefaultRouteSettings={'ThrottlingBurstLimit':100,'ThrottlingRateLimit':50})
# ---- Foundry gateway keys: the cleanup that revokes them, and the backend's grant to issue them ----
# The CloudFormation form of modules/ecs/key_cleanup.tf; tests/test_secure_gateway_key_cleanup_role.py holds both to the
# same statements. The cleanup is unconditional. The issuance policy DependsOn it, so the backend is never granted a key
# that nothing would revoke. Secure maintenance does other duties and has no access to these keys.
with (CP/'infrastructure/modules/ecs/key_cleanup.tf').open() as f: cleanup_tf=clean(hcl2.load(f))
# What the task may write on a key's row: one list for both installations.
KEY_ATTRIBUTES=next(block['key_cleanup_attributes'] for block in cleanup_tf['locals'] if 'key_cleanup_attributes' in block)
CLEANUP=PREFIX+'-key-cleanup'
arn=lambda rest: sub('arn:${AWS::Partition}:'+rest)
secret_arn=lambda name: arn('secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:'+name)
ISSUED=secret_arn('llm-gateway-foundry-*')  # services/llm_gateway_provisioning.virtual_key_secret_name
MANAGER,PURPOSE='ava-llm-gateway-provisioning','foundry-virtual-key'
OWNER_TAGS=['use_case','framework','deployment_id','gateway_deployment_id','gateway_endpoint']
KEY_TAG_KEYS=['managed_by','purpose']+OWNER_TAGS
SAME_ACCOUNT={'aws:SourceAccount':ref('AWS::AccountId')}
assumed_by=lambda service,condition: policy([{'Effect':'Allow','Action':'sts:AssumeRole','Principal':{'Service':service},'Condition':condition}])
tagged=lambda actions,resources,tags: {**stmt(actions,resources),'Condition':{'StringEquals':tags}}
r['KeyCleanupLogs']=resource('Logs::LogGroup',LogGroupName='/ecs/'+CLEANUP,RetentionInDays=90)
r['KeyCleanupRole']=resource('IAM::Role',AssumeRolePolicyDocument=assumed_by('ecs-tasks.amazonaws.com',{'StringEquals':SAME_ACCOUNT,'ArnLike':{'aws:SourceArn':arn('ecs:${AWS::Region}:${AWS::AccountId}:*')}}),Policies=[{'PolicyName':'gateway-key-cleanup','PolicyDocument':policy([
    # A Scan cannot be limited to some rows: the role reads every row of this table, which holds references, not values.
    {'Sid':'ReadDeployments',**stmt(['dynamodb:Scan','dynamodb:GetItem'],tbl('deployments'))},
    # UpdateItem only, and only the key row's own attributes. ForAllValues is true for an absent key, hence Null.
    {'Sid':'WriteKeyRows',**stmt('dynamodb:UpdateItem',tbl('deployments')),'Condition':{
        'ForAllValues:StringLike':{'dynamodb:LeadingKeys':['DEPLOY#*']},
        'ForAllValues:StringEquals':{'dynamodb:Attributes':['pk','sk','status_history']+KEY_ATTRIBUTES},
        'Null':{'dynamodb:LeadingKeys':'false','dynamodb:Attributes':'false'},
        'StringEqualsIfExists':{'dynamodb:ReturnValues':['NONE','UPDATED_OLD','UPDATED_NEW']}}},
    # No tag condition: a key without this platform's tags must be seen to be left alone.
    {'Sid':'DescribeGatewayKeys',**stmt('secretsmanager:DescribeSecret',ISSUED)},
    {'Sid':'ReadAndDeleteOwnGatewayKeys',**tagged(['secretsmanager:GetSecretValue','secretsmanager:DeleteSecret'],ISSUED,{'aws:ResourceTag/managed_by':MANAGER})},
    {'Sid':'ReadGatewayMasterKey',**tagged('secretsmanager:GetSecretValue',secret_arn('ck-secure-input/deployment/llm-gateway/master_key/*'),{'aws:ResourceTag/ck-secure:managed-by':'control-plane','aws:ResourceTag/ck-secure:kind':'deployment/llm-gateway/master_key'})},
    {'Sid':'ReadLegacyGatewayMasterKey',**tagged('secretsmanager:GetSecretValue',secret_arn('*-litellm-????-secrets-??????'),{'aws:ResourceTag/Module':'llm-gateway'})},
    {'Sid':'AskStepFunctions',**stmt('states:DescribeExecution',arn('states:${AWS::Region}:${AWS::AccountId}:execution:'+PREFIX+'-deployment:*'))},
    {'Sid':'AppendGovernanceAudit',**stmt('dynamodb:PutItem',tbl('govern-audit'))},
])}])
r['KeyCleanupSg']=resource('EC2::SecurityGroup',GroupDescription='Gateway key cleanup task: no inbound traffic',VpcId=ref('VpcId'),SecurityGroupEgress=[{'IpProtocol':'tcp','FromPort':443,'ToPort':443,'CidrIp':'0.0.0.0/0','Description':'AWS APIs and the gateway, HTTPS only'}],Tags=[{'Key':'Name','Value':CLEANUP+'-sg'}])
cleanup_env={'ENVIRONMENT':'production','AWS_REGION':ref('AWS::Region'),'AWS_DEFAULT_REGION':ref('AWS::Region'),**pick('DEPLOYMENTS_TABLE_NAME','GOVERN_AUDIT_TABLE_NAME')}
r['KeyCleanupTask']=resource('ECS::TaskDefinition',Family=CLEANUP,RequiresCompatibilities=['FARGATE'],NetworkMode='awsvpc',Cpu='256',Memory='1024',ExecutionRoleArn=get('ExecutionRole'),TaskRoleArn=get('KeyCleanupRole'),RuntimePlatform={'CpuArchitecture':'X86_64','OperatingSystemFamily':'LINUX'},ContainerDefinitions=[{'Name':'key-cleanup','Image':ref('ImageUri'),'Essential':True,'Command':['python','-m','cli.gateway_key_cleanup'],'Environment':[{'Name':k,'Value':v} for k,v in cleanup_env.items()],'LogConfiguration':{'LogDriver':'awslogs','Options':{'awslogs-group':ref('KeyCleanupLogs'),'awslogs-region':ref('AWS::Region'),'awslogs-stream-prefix':'sweep'}}}])
r['KeyCleanupScheduleRole']=resource('IAM::Role',AssumeRolePolicyDocument=assumed_by('scheduler.amazonaws.com',{'StringEquals':SAME_ACCOUNT}),Policies=[{'PolicyName':'run-key-cleanup','PolicyDocument':policy([
    {**stmt('ecs:RunTask',arn('ecs:${AWS::Region}:${AWS::AccountId}:task-definition/'+CLEANUP+':*')),'Condition':{'ArnEquals':{'ecs:cluster':get('Cluster')}}},
    tagged('iam:PassRole',[get('KeyCleanupRole'),get('ExecutionRole')],{'iam:PassedToService':'ecs-tasks.amazonaws.com'}),
])}])
r['KeyCleanupSchedule']=resource('Scheduler::Schedule',Name=CLEANUP,Description='Revokes LLM gateway keys that no deployment uses any more',ScheduleExpression='rate(15 minutes)',State='ENABLED',FlexibleTimeWindow={'Mode':'OFF'},Target={'Arn':get('Cluster'),'RoleArn':get('KeyCleanupScheduleRole'),
    'EcsParameters':{'TaskDefinitionArn':ref('KeyCleanupTask'),'LaunchType':'FARGATE','NetworkConfiguration':{'AwsvpcConfiguration':{'Subnets':split('PublicSubnets'),'SecurityGroups':[get('KeyCleanupSg','GroupId')],'AssignPublicIp':'ENABLED'}}},
    # The next run is 15 minutes away. Two that overlap are safe: each key is claimed by one of them.
    'RetryPolicy':{'MaximumEventAgeInSeconds':600,'MaximumRetryAttempts':2}})
# The task prints one JSON line per sweep. Like the alarms of modules/ecs, these have no action until an operator adds one.
for _name,_pattern,_metric,_value in (('KeyCleanupOkMetric','($.ok IS TRUE)','SweepsCompleted','1'),('KeyCleanupAttentionMetric','($.attention = *)','KeysNeedingAttention','$.attention')):
    r[_name]=resource('Logs::MetricFilter',LogGroupName=ref('KeyCleanupLogs'),FilterPattern='{ ($.event = "gateway_key_cleanup") && '+_pattern+' }',MetricTransformations=[{'MetricName':_metric,'MetricNamespace':CLEANUP,'MetricValue':_value}])
alarm=lambda suffix,description,metric,statistic,comparison,threshold,missing: resource('CloudWatch::Alarm',AlarmName=CLEANUP+'-'+suffix,AlarmDescription=description,Namespace=CLEANUP,MetricName=metric,Statistic=statistic,Period=3600,EvaluationPeriods=1,ComparisonOperator=comparison,Threshold=threshold,TreatMissingData=missing)
r['KeyCleanupStoppedAlarm']=alarm('stopped','No gateway key cleanup completed without errors for an hour. Keys of destroyed deployments may still work.','SweepsCompleted','Sum','LessThanThreshold',1,'breaching')
r['KeyCleanupAttentionAlarm']=alarm('attention','A gateway key could not be revoked, or its state could not be proven. An operator must check it.','KeysNeedingAttention','Maximum','GreaterThanThreshold',0,'missing')
# Issuance (services/llm_gateway_provisioning): one secret per deployment, under this name and with these seven tags. The
# runtime still proves all seven and the document before it reuses, revokes or deletes a key. Master keys are not granted
# here: the backend already reads tagged staged inputs, ck-gw-litellm-*-secrets-* and the exact SecureGatewaySecretArns.
ISSUE_TAGS={'StringEquals':{'aws:RequestTag/managed_by':MANAGER,'aws:RequestTag/purpose':PURPOSE},'Null':{f'aws:RequestTag/{k}':'false' for k in OWNER_TAGS},'ForAllValues:StringEquals':{'aws:TagKeys':KEY_TAG_KEYS}}
# A managed policy: the task role's inline policies are already close to IAM's 10,240 characters, and the parameter
# ARN lists grow them further.
r['GatewayKeyIssuancePolicy']={**resource('IAM::ManagedPolicy',Description='The backend issues and withdraws Foundry gateway keys',Roles=[ref('TaskRole')],PolicyDocument=policy([
    {'Sid':'CreateOwnGatewayKey',**stmt(['secretsmanager:CreateSecret','secretsmanager:TagResource'],ISSUED),'Condition':ISSUE_TAGS},
    # Metadata only, and no tag condition: with one, a secret that does not exist yet would answer AccessDenied instead.
    {'Sid':'DescribeGatewayKeys',**stmt('secretsmanager:DescribeSecret',ISSUED)},
    {'Sid':'UseOwnGatewayKeys',**tagged(['secretsmanager:GetSecretValue','secretsmanager:DeleteSecret'],ISSUED,{'aws:ResourceTag/managed_by':MANAGER,'aws:ResourceTag/purpose':PURPOSE})},
])),'DependsOn':['KeyCleanupSchedule','KeyCleanupOkMetric','KeyCleanupAttentionMetric','KeyCleanupStoppedAlarm','KeyCleanupAttentionAlarm']}
write('service.json',{'AWSTemplateFormatVersion':'2010-09-09','Description':'Authenticated CK control-plane backend on ECS Fargate behind HTTPS API Gateway and private ALB','Parameters':params,'Conditions':conditions,'Resources':r,'Outputs':{'ApiUrl':output(get('HttpApi','ApiEndpoint')),'ClusterName':output(ref('Cluster')),'ServiceName':output(get('Service','Name')),'TaskRoleArn':output(get('TaskRole')),'SecureJobsQueueUrl':output(ref('SecureJobsQueue')),'SecureJobsDlqArn':output(get('SecureJobsDlq'))}})
print(f'Generated runtime stack: {len(r)} resources.')
