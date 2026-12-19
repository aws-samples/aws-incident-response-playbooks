-- =============================================================================
-- Athena Queries: IAM Credential Compromise Investigation
-- Companion resource for IRP-CredCompromise.md
-- =============================================================================
-- Prerequisites:
--   - CloudTrail logs delivered to S3 and queryable via Athena
--   - Replace placeholder values: AKIAIOSFODNN7EXAMPLE, START_TIME, END_TIME,
--     ACCOUNT_ID, USER_NAME, PROVIDER_ARN
--   - Adjust table name (cloudtrail_logs) to match your Athena table
-- =============================================================================

-- ---------------------------------------------------------------------------
-- 1. All API calls made by a specific access key in a time window
-- Purpose: Establish the full scope of activity for the credential under review
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, awsRegion, sourceIPAddress, userAgent,
       requestParameters, responseElements, errorCode
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 2. Unique source IPs and user agents for a credential
-- Purpose: Distinguish legitimate usage from unauthorized usage by comparing
--          known IPs (corporate egress, VPN) to unfamiliar ones
-- ---------------------------------------------------------------------------
SELECT sourceIPAddress, userAgent, COUNT(*) as call_count,
       MIN(eventTime) as first_seen, MAX(eventTime) as last_seen
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
GROUP BY sourceIPAddress, userAgent
ORDER BY first_seen ASC;


-- ---------------------------------------------------------------------------
-- 3. Persistence mechanisms created by the principal under investigation
-- Purpose: Identify if new access paths (users, credentials, policies, roles,
--          trust policies, identity providers, functions) were created or
--          changed that would survive credential deactivation
-- Notes:   Covers the long-term key, the user's temporary credentials
--          (GetSessionToken and console sessions are logged under the user
--          ARN; GetFederationToken sessions under sessionIssuer), and
--          temporary credentials issued from the key (query 7). For role
--          sessions created from these, re-run with the assumed-role ARN
--          from query 7 in place of the user ARN.
--          Failed calls are included (errorCode is returned) so attempted
--          persistence is visible. Event names are not filtered by
--          eventSource, so check the eventSource column (for example,
--          CreateUser and CreateGroup also match identitystore.amazonaws.com).
--          For persistence created by other principals, such as users or
--          roles the threat actor created, use query 9.
-- ---------------------------------------------------------------------------
WITH issued AS (
  SELECT DISTINCT json_extract_scalar(responseElements, '$.credentials.accessKeyId') AS key_id
  FROM cloudtrail_logs
  WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
    AND eventSource = 'sts.amazonaws.com'
    AND eventName IN ('GetSessionToken', 'GetFederationToken', 'AssumeRole')
    AND (errorCode IS NULL OR errorCode = '')
    AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
)
SELECT eventTime, eventSource, eventName, userIdentity.arn AS actor_arn,
       userIdentity.accessKeyId, sourceIPAddress, errorCode,
       requestParameters, responseElements
FROM cloudtrail_logs
WHERE (userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
       OR userIdentity.accessKeyId IN (SELECT key_id FROM issued WHERE key_id IS NOT NULL)
       OR userIdentity.arn = 'arn:aws:iam::ACCOUNT_ID:user/USER_NAME'
       OR userIdentity.sessionContext.sessionIssuer.arn = 'arn:aws:iam::ACCOUNT_ID:user/USER_NAME')
  AND eventName IN (
        -- users and credentials
        'CreateUser', 'CreateAccessKey', 'UpdateAccessKey',
        'CreateLoginProfile', 'UpdateLoginProfile',
        'CreateVirtualMFADevice', 'EnableMFADevice', 'DeactivateMFADevice',
        'CreateServiceSpecificCredential', 'UploadSSHPublicKey', 'UploadSigningCertificate',
        -- permissions
        'AttachUserPolicy', 'PutUserPolicy', 'AttachRolePolicy', 'PutRolePolicy',
        'CreateGroup', 'AddUserToGroup', 'AttachGroupPolicy', 'PutGroupPolicy',
        'CreatePolicy', 'CreatePolicyVersion', 'SetDefaultPolicyVersion',
        'DeleteUserPermissionsBoundary', 'DeleteRolePermissionsBoundary',
        'PutUserPermissionsBoundary', 'PutRolePermissionsBoundary',
        -- roles and trust
        'CreateRole', 'UpdateAssumeRolePolicy', 'UpdateRole',
        'CreateInstanceProfile', 'AddRoleToInstanceProfile',
        -- identity providers
        'CreateSAMLProvider', 'UpdateSAMLProvider',
        'CreateOpenIDConnectProvider', 'AddClientIDToOpenIDConnectProvider',
        'UpdateOpenIDConnectProviderThumbprint',
        -- compute, resource policies and logging
        'CreateFunction', 'UpdateFunctionCode', 'AddPermission',
        'CreateEventSourceMapping', 'PutBucketPolicy',
        'CreateTrail', 'StopLogging', 'DeleteTrail')
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 4. Data access events (S3, DynamoDB, Secrets Manager, SSM)
-- Purpose: Determine if sensitive data was accessed by the credential
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, eventSource, requestParameters, sourceIPAddress
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND eventSource IN ('s3.amazonaws.com', 'dynamodb.amazonaws.com',
                      'secretsmanager.amazonaws.com', 'ssm.amazonaws.com')
  AND eventName IN ('GetObject', 'GetItem', 'BatchGetItem', 'GetSecretValue',
                    'GetParameter', 'GetParameters')
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 5. Cross-account role assumptions from the credential
-- Purpose: Identify lateral movement to other AWS accounts
-- Notes:   Covers AssumeRole calls signed with the long-term key only; see
--          query 7 for calls made with temporary credentials issued from it.
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, requestParameters, responseElements,
       sourceIPAddress, recipientAccountId
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND eventName = 'AssumeRole'
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 6. Error events (failed API calls indicate reconnaissance or permission testing)
-- Purpose: Understand what the credential attempted but was denied
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, errorCode, errorMessage, sourceIPAddress
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND errorCode IS NOT NULL
  AND errorCode != ''
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 7. Temporary credentials and role sessions issued from the key
-- Purpose: A threat actor can use the key to call GetSessionToken,
--          GetFederationToken or AssumeRole. The resulting ASIA... credentials
--          stay valid after the key is deactivated (up to 36 hours for
--          GetSessionToken/GetFederationToken, up to the role's maximum session
--          duration for AssumeRole) and are logged under their own accessKeyId.
-- Notes:   For role chaining, re-run with the issued ASIA... IDs in place of
--          the AKIA... key until no new IDs appear.
--          Cross-account AssumeRole is also logged in the role owner's account,
--          but there with userIdentity.type = 'AWSAccount' and no accessKeyId,
--          so this filter never matches in that account (the two copies of the
--          event share a sharedEventID). In the role owner's account, search by
--          json_extract_scalar(requestParameters, '$.roleArn') and
--          json_extract_scalar(responseElements, '$.credentials.accessKeyId')
--          instead.
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, awsRegion, sourceIPAddress, userAgent,
       recipientAccountId,
       json_extract_scalar(requestParameters, '$.roleArn') AS role_arn,
       json_extract_scalar(requestParameters, '$.roleSessionName') AS role_session_name,
       json_extract_scalar(requestParameters, '$.name') AS federated_user_name,
       json_extract_scalar(requestParameters, '$.durationSeconds') AS duration_seconds,
       json_extract_scalar(responseElements, '$.credentials.accessKeyId') AS issued_access_key_id,
       json_extract_scalar(responseElements, '$.credentials.expiration') AS expiration
FROM cloudtrail_logs
WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
  AND eventSource = 'sts.amazonaws.com'
  AND eventName IN ('GetSessionToken', 'GetFederationToken', 'AssumeRole')
  AND (errorCode IS NULL OR errorCode = '')
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 8. Activity using temporary credentials issued from the key
-- Purpose: Find what was done with the credentials from query 7, including
--          lateral movement. The second condition is a backstop for events
--          where accessKeyId is missing: it matches GetSessionToken sessions
--          (logged as the IAM user) and GetFederationToken sessions (logged as
--          FederatedUser, issued by the IAM user). It also returns the user's
--          console sessions.
-- Notes:   Set END_TIME at least 36 hours after the last issuance in query 7.
--          Role sessions in another account are logged in that account: run
--          this query against that account's (or the organization trail's)
--          table. In a single-account table for the role owner's account the
--          issued subquery finds nothing (see query 7 notes), so list the
--          issued ASIA... IDs from query 7 in its place.
-- ---------------------------------------------------------------------------
WITH issued AS (
  SELECT DISTINCT json_extract_scalar(responseElements, '$.credentials.accessKeyId') AS key_id
  FROM cloudtrail_logs
  WHERE userIdentity.accessKeyId = 'AKIAIOSFODNN7EXAMPLE'
    AND eventSource = 'sts.amazonaws.com'
    AND eventName IN ('GetSessionToken', 'GetFederationToken', 'AssumeRole')
    AND (errorCode IS NULL OR errorCode = '')
    AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
)
SELECT eventTime, userIdentity.type AS identity_type, userIdentity.arn AS identity_arn,
       userIdentity.accessKeyId, eventSource, eventName, awsRegion,
       sourceIPAddress, userAgent, errorCode, requestParameters, responseElements
FROM cloudtrail_logs
WHERE (
        userIdentity.accessKeyId IN (SELECT key_id FROM issued WHERE key_id IS NOT NULL)
     OR (
          (userIdentity.arn = 'arn:aws:iam::ACCOUNT_ID:user/USER_NAME'
           OR userIdentity.sessionContext.sessionIssuer.arn = 'arn:aws:iam::ACCOUNT_ID:user/USER_NAME')
          AND userIdentity.accessKeyId LIKE 'ASIA%'
        )
      )
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 9. All identity write calls in the account during the incident window
-- Purpose: Find persistence created by ANY principal, including users and
--          roles the threat actor created. Review every actor you cannot
--          explain; for each new principal, re-run queries 1–8 with its key
--          IDs (or query 3 with its ARN). Repeat until no new principals
--          appear.
-- Notes:   Run in every account the threat actor reached (or against the
--          organization trail). Also surfaces IAM Identity Center enablement
--          (StartSSO), IAM Roles Anywhere trust anchors and profiles, and
--          Organizations changes. IAM Roles Anywhere is Regional: use
--          awsRegion in its containment commands. Your own containment
--          actions appear too, so note the responder role ARNs.
--          Remove the errorCode line to include failed attempts.
-- ---------------------------------------------------------------------------
SELECT userIdentity.arn AS actor_arn, userIdentity.type AS actor_type,
       recipientAccountId, awsRegion, eventSource, eventName,
       COUNT(*) AS call_count,
       MIN(eventTime) AS first_seen, MAX(eventTime) AS last_seen,
       array_agg(DISTINCT sourceIPAddress) AS source_ips
FROM cloudtrail_logs
WHERE eventSource IN ('iam.amazonaws.com', 'sso.amazonaws.com',
                      'sso-directory.amazonaws.com', 'identitystore.amazonaws.com',
                      'organizations.amazonaws.com', 'rolesanywhere.amazonaws.com')
  AND NOT regexp_like(eventName, '^(Get|List|Describe|Generate|Simulate|Search)')
  AND (errorCode IS NULL OR errorCode = '')
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
GROUP BY userIdentity.arn, userIdentity.type, recipientAccountId, awsRegion,
         eventSource, eventName
ORDER BY first_seen ASC;


-- ---------------------------------------------------------------------------
-- 10. Role trust policies created or changed during the incident window
-- Purpose: Show who can assume each new or changed role: other AWS accounts,
--          identity providers (Federated), IAM Roles Anywhere, or any principal.
-- Notes:   other_account_ids lists 12-digit numbers in the policy other than
--          this account (it can include aws:SourceAccount or ExternalId values).
--          trusts_any_aws_principal matches "AWS": "*", "AWS": ["*"] and
--          "Principal": "*". The flags are hints; read trust_policy for every
--          row. If the policy text appears URL-encoded, wrap it in url_decode().
--          assumeRolePolicyDocument (CreateRole) and policyDocument
--          (UpdateAssumeRolePolicy) are the IAM API parameter names; confirm
--          them on one event in your trail.
-- ---------------------------------------------------------------------------
WITH trust AS (
  SELECT eventTime, eventName, userIdentity.arn AS actor_arn, sourceIPAddress,
         recipientAccountId,
         json_extract_scalar(requestParameters, '$.roleName') AS role_name,
         COALESCE(json_extract_scalar(requestParameters, '$.assumeRolePolicyDocument'),
                  json_extract_scalar(requestParameters, '$.policyDocument')) AS trust_policy
  FROM cloudtrail_logs
  WHERE eventSource = 'iam.amazonaws.com'
    AND eventName IN ('CreateRole', 'UpdateAssumeRolePolicy')
    AND (errorCode IS NULL OR errorCode = '')
    AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
)
SELECT eventTime, eventName, actor_arn, sourceIPAddress, recipientAccountId, role_name,
       filter(array_distinct(regexp_extract_all(trust_policy, '[0-9]{12}')),
              x -> x <> recipientAccountId) AS other_account_ids,
       strpos(trust_policy, 'Federated') > 0 AS trusts_identity_provider,
       strpos(trust_policy, 'rolesanywhere.amazonaws.com') > 0 AS trusts_roles_anywhere,
       regexp_like(trust_policy, '"AWS"\s*:\s*\[?\s*"\*"|"Principal"\s*:\s*"\*"') AS trusts_any_aws_principal,
       trust_policy
FROM trust
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 11. SAML and OIDC provider changes by any principal
-- Purpose: A new provider, a new OIDC client ID, or new SAML metadata lets the
--          threat actor federate into roles that trust the provider.
--          See also athena-queries-federated-access-abuse.sql queries 3 and 5.
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, userIdentity.arn AS actor_arn, sourceIPAddress,
       recipientAccountId, requestParameters, responseElements, errorCode
FROM cloudtrail_logs
WHERE eventSource = 'iam.amazonaws.com'
  AND eventName IN ('CreateSAMLProvider', 'UpdateSAMLProvider', 'DeleteSAMLProvider',
                    'CreateOpenIDConnectProvider', 'DeleteOpenIDConnectProvider',
                    'AddClientIDToOpenIDConnectProvider',
                    'RemoveClientIDFromOpenIDConnectProvider',
                    'UpdateOpenIDConnectProviderThumbprint')
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;


-- ---------------------------------------------------------------------------
-- 12. Role sessions created through a specific provider
-- Purpose: Find which roles the threat actor federated into with the provider
--          from query 11, and the temporary key IDs to trace with query 8.
-- Notes:   Replace PROVIDER_ARN, e.g. arn:aws:iam::ACCOUNT_ID:saml-provider/NAME
--          or arn:aws:iam::ACCOUNT_ID:oidc-provider/ISSUER. To trace the
--          sessions with query 8, list the issued key IDs in place of query
--          8's issued subquery.
-- ---------------------------------------------------------------------------
SELECT eventTime, eventName, sourceIPAddress, userAgent,
       json_extract_scalar(requestParameters, '$.roleArn') AS role_arn,
       json_extract_scalar(requestParameters, '$.roleSessionName') AS role_session_name,
       json_extract_scalar(responseElements, '$.credentials.accessKeyId') AS issued_access_key_id,
       errorCode
FROM cloudtrail_logs
WHERE eventSource = 'sts.amazonaws.com'
  AND ((eventName = 'AssumeRoleWithSAML'
        AND json_extract_scalar(requestParameters, '$.principalArn') = 'PROVIDER_ARN')
    OR (eventName = 'AssumeRoleWithWebIdentity'
        AND json_extract_scalar(responseElements, '$.provider') = 'PROVIDER_ARN'))
  AND eventTime BETWEEN 'START_TIME' AND 'END_TIME'
ORDER BY eventTime ASC;
