"""Pulp REST API constants."""

# Content collision policies (what to do when published content
# differs from this build under the same natural key). Defines the
# shared vocabulary adopted by Java publish and intended for other
# ecosystem publish paths once migrated, so CLI flags, env vars, and
# Tekton params align; set per environment via the release plan
# admission (e.g. 'replace' on stage landing repositories, 'error' in
# production).
COLLISION_POLICY_ERROR: str = "error"
COLLISION_POLICY_REPLACE: str = "replace"
COLLISION_POLICY_SKIP: str = "skip"
COLLISION_POLICIES: tuple[str, ...] = (
    COLLISION_POLICY_ERROR,
    COLLISION_POLICY_REPLACE,
    COLLISION_POLICY_SKIP,
)

# Authentication types
AUTH_TYPE_TBR: str = "tbr"
AUTH_TYPE_CERT: str = "cert"
AUTH_TYPES: frozenset[str] = frozenset({AUTH_TYPE_TBR, AUTH_TYPE_CERT})

# HTTP client and error handling constants
DEFAULT_TIMEOUT_SECONDS: float = 300.0

# Task polling configuration
TASK_CANCEL_TIMEOUT_SECONDS: float = 15.0

# Content API URL path templates
CONTENT_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/maven/artifact/upload/"
)
MAVEN_ARTIFACT_LIST_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/maven/artifact/"
)
METADATA_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/maven/metadata/upload/"
)
REPO_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/repositories/maven/maven/"
)
MAVEN_DISTRIBUTION_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/distributions/maven/maven/"
)

# Repository sub-resource URL templates (plugin-agnostic)
REPOSITORY_VERSIONS_API_PATH_TEMPLATE: str = "{repository_href}versions/"

# Domain-wide listing of repository versions (all repositories in the
# Pulp domain), filterable by content unit href
DOMAIN_REPOSITORY_VERSIONS_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/repository_versions/"
)

# Pulp File plugin API URL path templates
FILE_CONTENT_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/file/files/"
)
FILE_REPO_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/repositories/file/file/"
)
FILE_DISTRIBUTION_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/distributions/file/file/"
)

# Pulp npm plugin API URL path templates
NPM_REPO_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/repositories/npm/npm/"
)
NPM_CONTENT_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/npm/packages/"
)

# Pulp Python plugin API URL path templates
PYTHON_REPO_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/repositories/python/python/"
)
PYTHON_CONTENT_API_PATH_TEMPLATE: str = (
    "/api/pulp/{domain}/api/v3/content/python/packages/"
)

# Task polling configuration
TASK_POLL_INITIAL_INTERVAL_SECONDS = 2.0
TASK_POLL_MAX_INTERVAL_SECONDS = 30.0
TASK_POLL_BACKOFF_FACTOR = 1.5
TASK_POLL_JITTER_FACTOR = 0.2
TASK_POLL_TIMEOUT_SECONDS = 2700.0
