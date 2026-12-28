import os
import re
from collections.abc import Callable
from contextlib import closing

import google.auth
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import Session
from google.auth.exceptions import GoogleAuthError
from google.auth.identity_pool import Credentials
from google.auth.transport.requests import AuthorizedSession
from requests.exceptions import RequestException

TOPIC_ENV = "JAY_IDENTITY_CHECK_TOPIC"


def check_aws_workload_identity() -> str:
    """Verify Jay's AWS assumed role with STS GetCallerIdentity."""
    role_arn = os.environ.get("AWS_ROLE_ARN", "")
    role = re.fullmatch(r"arn:aws:iam::(\d{12}):role/(?:.*/)?([^/]+)", role_arn)
    if not role or not os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE"):
        return "AWS: web identity is not configured"
    try:
        session = Session()
        credentials = session.get_credentials()
        if not credentials or credentials.method != "assume-role-with-web-identity":
            return "AWS: the SDK did not select web identity"
        with closing(
            session.create_client(
                "sts",
                region_name="us-east-1",
                config=Config(connect_timeout=5, read_timeout=10),
            )
        ) as sts:
            arn = sts.get_caller_identity()["Arn"]
    except (BotoCoreError, ClientError) as error:
        return f"AWS: GetCallerIdentity failed ({type(error).__name__})"
    if not arn.startswith(f"arn:aws:sts::{role[1]}:assumed-role/{role[2]}/"):
        return "AWS: STS returned an unexpected role"
    return f"AWS: verified {arn}"


def check_google_workload_identity() -> str:
    """Verify Jay's Google Cloud federation by reading a test Pub/Sub topic."""
    topic = os.environ.get(TOPIC_ENV, "")
    if not re.fullmatch(r"projects/[a-z0-9-]+/topics/[a-zA-Z0-9_-]+", topic):
        return "Google Cloud: the test topic is not configured"
    if not os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"):
        return "Google Cloud: workload identity is not configured"
    try:
        credentials, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/pubsub"]
        )
        if (
            not isinstance(credentials, Credentials)
            or credentials.service_account_email
        ):
            return "Google Cloud: the SDK did not select direct federation"
        with AuthorizedSession(credentials, max_refresh_attempts=0) as session:
            response = session.get(
                f"https://pubsub.googleapis.com/v1/{topic}",
                timeout=10,
                allow_redirects=False,
            )
    except (GoogleAuthError, RequestException) as error:
        return f"Google Cloud: topic lookup failed ({type(error).__name__})"
    if response.status_code != 200:
        return f"Google Cloud: topic lookup returned HTTP {response.status_code}"
    return "Google Cloud: verified read access to the test Pub/Sub topic"


def workload_identity_tools() -> list[Callable[[], str]]:
    if os.environ.get(TOPIC_ENV):
        return [check_aws_workload_identity, check_google_workload_identity]
    return []
