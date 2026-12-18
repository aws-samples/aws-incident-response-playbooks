-- =============================================================================
-- Athena Queries: IAM Credential Compromise Investigation
-- Companion resource for IRP-CredCompromise.md
-- =============================================================================
-- Prerequisites:
--   - CloudTrail logs delivered to S3 and queryable via Athena
--   - Replace placeholder values: AKIAIOSFODNN7EXAMPLE, START_TIME, END_TIME,
--     ACCOUNT_ID, USER_NAME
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
-- Purpose: Identify if new access paths (users, roles, keys, functions) were
--          created that would survive credential deactivation
-- Notes:   Covers the long-term key, the user's temporary credentials
--          (GetSessionToken and console sessions are logged under the user
--          ARN; GetFederationToken sessions under sessionIssuer), and
--          temporary credentials issued from the key (query 7). For role
--          sessions created from these, re-run with the assumed-role ARN
--          from query 7 in place of the user ARN.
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
  AND eventName IN ('CreateUser', 'CreateRole', 'CreateAccessKey',
                    'CreateLoginProfile', 'AttachUserPolicy', 'AttachRolePolicy',
                    'PutUserPolicy', 'PutRolePolicy', 'UpdateAssumeRolePolicy',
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
