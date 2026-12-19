![Pontive SDK for Python](https://raw.githubusercontent.com/pontivehq/pontive-python/main/.github/assets/banner.png)

# Pontive SDK for Python

[Pontive](https://www.pontive.com) for Python servers: protect an API or an MCP
server with Pontive access tokens, keep signed-in sessions for a web app, check
permissions for a verified caller, and manage your instance through the
management API. The same behavior as
[`@pontive/server`](https://www.npmjs.com/package/@pontive/server),
with the same option names (in snake_case), environment variables, error codes
and cookies.

```sh
pip install pontive              # the core
pip install "pontive[fastapi]"   # or [flask], [django], [mcp], [sqlalchemy]
```

Python 3.10 and later. Typed. Every call that does I/O has a sync method and an
async one prefixed `a` (`verify_token` / `averify_token`), on the same object.

| You are building | Use |
| --- | --- |
| An API or MCP server that accepts Pontive access tokens | `ResourceServer`, and `pontive.fastapi` / `pontive.flask` / `pontive.django` / `pontive.mcp` |
| A web app whose server signs users in and holds the session | `ServerAuth`, and its middleware for your framework |
| Permission checks for the caller, delegated or not | `AuthorizationClient` |
| Which rows of your own copy of your resources someone may see, as SQL | `client.authz.filter`, `ResourceFilter.to_sql`, `pontive.sqlalchemy`, `pontive.django` |
| A person's approval before an agent acts | `ResourceServer` gates, `pontive.mcp.require_tool`, `CibaClient` |
| A user's Google or Slack token for an agent or an MCP server acting for them | `ProviderTokens`, `pontive.mcp.elicit_interaction` |
| A paid call: its authorization and its consume or hold in one request | `client.transactions.require_and_consume`, `require_and_hold`, `pontive.mcp.ToolDecisions` |
| Usage billed to the caller's Customer, per member, agent and third-party client | `client.usage.from_token`, `client.entitlements.from_token` |
| LLM calls through the `anthropic` and `openai` SDKs, held before and settled from their usage | `pontive.ai.http_client`, `client.ai.from_token(...).bind(...)` |
| Users, organizations, apps, roles, webhooks, billing: the management API | `Pontive`, `AsyncPontive` |

## Protect an API

```python
from pontive import ResourceServer

rs = ResourceServer(
    issuer="https://acme.auth.us.pontive.app",   # or a list, for several auth domains
    resource="https://api.acme.com",             # the API's identifier, as registered
    scopes=["files:read", "files:write"],
)

principal = rs.verify(request_headers, scopes=["files:read"])   # raises BearerError (401/403)
principal = await rs.averify_token(token, scopes=["files:read"])
```

Tokens are verified locally against the issuer's cached keys: `typ` must be
`at+jwt`, `aud` must hold `resource`, `exp`/`nbf` allow 60 seconds of skew,
and only `RS256`, `PS256` and `ES256` are accepted. A missing or failing token
is a `BearerError` whose `to_response()` is the `401`/`403` with the
`WWW-Authenticate` challenge MCP clients follow.

`Principal` carries `sub`, `kind` (`user`, `service_account`, `agent`),
`client_id`, `org_id`, `roles`, `permissions`, `scopes`, `claims` (every claim,
the claims template's included), `token`, `is_delegated` with `actor`,
`third_party_client` (a `ThirdPartyClient` with the app's `app_…` `id` and its
`origin`, `cimd` or `dcr`, when a third-party client such as Claude or Cursor
holds the token; a call a service account relayed keeps it), and
`approval_permissions` and `approval_scopes` (see [Agent approvals](#agent-approvals)).

> **A delegated token** (`principal.is_delegated`: an agent acting for a user)
> has the user as `sub` and the agent as `actor`. Its authority is the
> intersection of the two. Never read or write by `sub` alone: check it by
> token with `AuthorizationClient`. Tenant data keys on `org_id`, never `sub`.

### FastAPI

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from pontive import Principal
from pontive.fastapi import add_resource_server, require_bearer

app = FastAPI()
add_resource_server(app, rs)  # /.well-known/oauth-protected-resource, and RFC 6750 error bodies

@app.get("/files")
async def files(principal: Annotated[Principal, Depends(require_bearer(rs, scopes=["files:read"]))]):
    return {"caller": principal.sub, "organization": principal.org_id}
```

### Flask

```python
from pontive.flask import current_principal, register_well_known, require_bearer

register_well_known(app, rs)

@app.get("/files")
@require_bearer(rs, scopes=["files:read"])
def files():
    return {"caller": current_principal().sub}
```

### Django

```python
from pontive.django import require_bearer, well_known_urls

@require_bearer(rs, scopes=["files:read"])
def files(request):
    return JsonResponse({"caller": request.principal.sub})

urlpatterns = [*well_known_urls(rs), path("files", files)]
```

`require_bearer` also takes `roles=` and `permissions=`: each listed must be in
the token, or the answer is `403` `insufficient_permission`. They read the
token's claims, which reflect the organization the token was issued for; for a
decision on a resource, use the authorization client. A permission the token
holds only with a person's approval makes an action check instead, and answers
`403` `approval_required` until someone approves (see [Agent approvals](#agent-approvals)).

### MCP servers

```python
from mcp.server.mcpserver import Context, MCPServer   # FastMCP in mcp 1.x
from pontive.mcp import TokenVerifier, auth_settings, require_tool

rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://mcp.acme.com/mcp")
server = MCPServer("acme-files", token_verifier=TokenVerifier(rs), auth=auth_settings(rs, scopes=["files:read"]))

@server.tool()
async def write_file(path: str, content: str, ctx: Context) -> str:
    principal = await require_tool(rs, ctx, "write_file", {"path": path, "content": content})
    ...
```

`require_tool` holds the call to the scopes that list the tool, and to a
person's approval when one of them is gated (see [Agent approvals](#agent-approvals));
a refusal is the tool's error result. Per-tool scopes come from the API's
scopes: pass the dashboard's scopes with their `tools`
(`scopes=[{"key": "files:read", "tools": [{"name": "read_file", "title": "Read a file"}]}]`),
or `metadata_fetch=MetadataFetch(api_id=..., credential=..., management_url=...)`
to read them, and the metadata, from Pontive. `rs.authorize_tool(principal, name, arguments)`
is the same check without the MCP context, and `rs.authorize_tool_calls(principal, body)`
checks every `tools/call` in a JSON-RPC body before the transport sees it. Give
it the body as received, bytes or str, and pass the transport those same bytes:
it reads them as the MCP SDK does. A body it cannot read, or one JSON readers
read differently, raises `JSONRPCBodyError`, whose `to_response()` is the `400`
with a JSON-RPC error: `-32700` for no JSON-RPC message, `-32600` for a member
such as `method` or `name` named twice or in another case, data after the
message, or bytes that are not UTF-8. Such a body could get the gate to check
one tool while the server runs another, so it is refused, never passed on.

## Sessions for a web app

A confidential app (one with a client secret) signs users in on its server and
keeps the session in an encrypted, HttpOnly cookie. The middleware refreshes the
access token shortly before it expires, before your handler runs.

```sh
export PONTIVE_ISSUER=https://acme.auth.us.pontive.app
export PONTIVE_CLIENT_ID=app_...
export PONTIVE_CLIENT_SECRET=...
export PONTIVE_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
```

Register `https://<your origin>/api/auth/callback` as a redirect URI and
`https://<your origin>/` as a post-logout redirect URI on the app (`after_sign_out_path`). Sign-in
starts at `/api/auth/login?returnTo=/somewhere`, sign-out at `/api/auth/logout`.

`/api/auth/login` passes `organization_id`, `login_hint` and `invite_token` from its
own query on to the authorization request (`auth.login_path()` takes the same three).
It can be the app's **Sign-in URL** (`initiate_login_uri`): an invitation's link lands
the invitee there with `invite_token`, and the sign-in page's flow accepts the
invitation as they sign in or sign up.

**Sign-in on your own page.** Pontive's sign-in and sign-up widgets work on the
app's own pages too, with the session still on the server. Give the page's
provider `auth.provider_props()`: in server mode `mode="server"`, `domain` the
routes' path (`/api/auth`), `signin_url`, `signup_url`, `issuer` and `scope`;
`.to_dict()` gives them by the provider's own names, for a template to pass as
JSON (`examples/flask_signin.py` and `examples/django_signin.py` load the
widgets and the browser SDK from a CDN and do it). The
widgets then call the auth server's frontend API under `/api/auth/v1/frontend`,
which the SDK forwards, so the app runs no auth proxy. It binds each flow's start
to an authorization request it pushes with the client secret (the issuer must
offer pushed authorization requests), keeps the app's own cookies to itself, and
vouches for the user's address with the secret (`proxy_hops`). The flow ends in a
code for `/api/auth/callback`, as a hosted sign-in does; a failed one lands on
`sign_in_path` with `?error=`. Signing out of such a session revokes its refresh
token rather than visiting the issuer's sign-out page.

### FastAPI (or any Starlette app)

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from pontive import ServerAuth, Session
from pontive.fastapi import PontiveMiddleware, get_session, require_session

auth = ServerAuth(base_url="https://app.acme.com")   # the rest from PONTIVE_*
app = FastAPI()
app.add_middleware(PontiveMiddleware, auth=auth)

@app.get("/")
async def home(session: Annotated[Session | None, Depends(get_session)]):
    return {"email": session.user.email if session else None}

@app.get("/account")
async def account(session: Annotated[Session, Depends(require_session)]):
    # Signed out, a page load is sent to sign in and back; anything else gets a 401.
    return {"email": session.user.email}
```

### Flask

```python
from pontive import ServerAuth
from pontive.flask import Pontive, current_session, login_required

Pontive(app, ServerAuth())

@app.get("/dashboard")
@login_required
def dashboard():
    return f"Hello {current_session().user.email}"
```

### Django

```python
# settings.py
MIDDLEWARE = [
    ...,
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "pontive.django.PontiveMiddleware",                         # after it
    "django.contrib.auth.middleware.LoginRequiredMiddleware",   # Django 5.1+: every view signed in
]
LOGIN_URL = "/api/auth/login"
PONTIVE = {"base_url": "https://app.acme.com"}   # ServerAuth's options; the rest from PONTIVE_*

# views.py
from django.contrib.auth.decorators import login_not_required

def dashboard(request):
    return HttpResponse(f"Hello {request.user.email}")

@login_not_required
def home(request):
    ...
```

While there is a Pontive session, `request.user` is a `PontiveUser`
(`is_authenticated`, `id`, `email`, `name`, `username`, and `.session`), so
Django's `LoginRequiredMiddleware`, `login_required` and templates' `user`
see the signed-in user; it has no database row and no Django permissions.
The SDK's routes answer before any view, so none of them needs
`@login_not_required`. Without Django's auth, `pontive.django.login_required`
guards a view and `request.pontive_session` is the session. The middleware is
sync and async capable.

### The session

`Session` has `user` (`id`, `email`, `name`, `username`, `picture`,
`email_verified`), `access_token` (to call APIs as the user), `expires_at`
(epoch seconds), `session_id`, `organization` (`id`, `roles`, `permissions`,
or `None`) and `claims`.

Move the session to another organization with
`auth.switch_organization_path(org_id, return_to="/team")`. A switch the user
cannot make comes back with `?organization_error=not_a_member` and leaves the
session as it was.

**Without a client secret** (a public app, `spa` or `native`, whose browser
SDK signs users in), `ServerAuth` runs in browser mode: it reads the
access-token cookie the auth server keeps current through the
[auth proxy](https://www.pontive.com/docs/sdk/auth-proxy), and sends a page
navigation whose token lapsed through the auth server's session handshake. It
never refreshes in this mode, so the browser stays the only thing that spends
the refresh token.

**Calling your API.** An app that calls an API of yours (a registered API)
signs in for it. Sign-in then sends the API's identifier as the RFC 8707
`resource`, so `session.access_token` is addressed to the API and refreshed for
it. One API per sign-in.

```python
from pontive import Api, ServerAuth

auth = ServerAuth(api=Api(resource=os.environ["PONTIVE_API_IDENTIFIER"], scopes=["read"]))

httpx.get("https://api.acme.com/data", headers={"Authorization": f"Bearer {session.access_token}"})
```

**Anything else** speaks `AuthRequest`/`AuthResponse`: `auth.handle(request)`
for the routes, `auth.refresh(request)` before your handler (apply
`outcome.set_cookies`, forward `outcome.cookie_header`), and
`auth.get_session(cookie_header)` anywhere. Pass the request's body as
`AuthRequest.body` where `auth.forwards_body(request)` says the SDK needs it,
and send each of the response's `Set-Cookie` headers exactly as written.

### Options

| Option | Default | |
| --- | --- | --- |
| `issuer` | `PONTIVE_ISSUER` | The auth domain |
| `client_id` | `PONTIVE_CLIENT_ID` | The app's id |
| `client_secret` | `PONTIVE_CLIENT_SECRET` | Selects server mode |
| `session_secret` | `PONTIVE_SESSION_SECRET` | 32+ characters; rotating it signs everyone out |
| `base_url` | `X-Forwarded-*`, then the request | The app's public origin; set it behind a proxy |
| `base_path` | `/api/auth` | Where the routes live |
| `scopes` | `openid email profile pontive:me:read pontive:me:manage` | A new app allows these; `offline_access` only if the app allows it (the session bounds the refresh token without it) |
| `api` | none | `Api(resource=…, scopes=[…])`: an API of yours to sign in for, so `session.access_token` is addressed to it (below) |
| `redirect_uri` | `{origin}{base_path}/callback` | |
| `sign_in_path` | none | Your own sign-in page: failed sign-ins land there with `?error=`. Without it they land on the SDK's error page, `/api/auth/error`, which says what to do and shows the error's code (the description goes to the log, never the page); one that ran on your own page lands on `/login` |
| `sign_up_path` | `/signup` | Your own sign-up page, for the provider's `signup_url` |
| `after_sign_in_path` | `/` | |
| `after_sign_out_path` | `/` | Where a sign-out lands; register it as the app's post-logout redirect URI |
| `cookie_name` | `pontive_session` | |
| `secure_cookies` | https origin | |
| `iframe_safe` | `"auto"` | `SameSite=None` on app-builder preview hosts |
| `preview_callback` | `"auto"` | The hosted preview callback on builder previews |
| `session_max_age_seconds` | 7 days | |
| `refresh_skew_seconds` | 60 | |
| `proxy_hops` | `PONTIVE_PROXY_HOPS`, else 1 | Proxies in front of your server, each appending to `X-Forwarded-For`: 1 behind one load balancer, 2 behind a CDN and a load balancer. Where the SDK reads the user's address to vouch for it to the auth server |
| `auth_path` | `/__pontive` | Browser mode: where the auth proxy is mounted |
| `http_client`, `async_http_client` | the SDK's own | `httpx` clients, e.g. for proxies or tests |

## Authorization checks

```python
from pontive import AuthorizationClient, ClientCredentials, ResourceRef

authz = AuthorizationClient(
    management_url="https://api.us.pontive.com",        # the authz host is https://authz.us.pontive.com
    issuer="https://acme.auth.us.pontive.app",          # to exchange client credentials
    credential=ClientCredentials("sa_...", "..."),     # holds sys:authz:check; or a key, or a function
)

authz.check(principal, "doc:write", ResourceRef("doc", "doc_1"), scopes=["files:write"])
authz.check_batch(principal, items)                      # one answer per item, 100 per request
authz.list_accessible(principal, resource_type="doc", permission="doc:read")
authz.filter_accessible(principal, chunks, lambda c: c.doc_id, resource_type="doc", permission="doc:read")
# and acheck, acheck_batch, alist_accessible, afilter_accessible
```

A delegated principal is checked by token, as the user-and-agent pair; anything
else by subject. A check by token names the API the token was verified for,
`principal.audience`, the resource server's `resource`, as
`subject.properties.audience`, so Pontive refuses a token minted for another
API of the instance too. A denial is `False`; a refused request raises
`AuthorizationError` with `status` and `code`. An action a person must approve
first raises `ApprovalRequiredError` (below); `check_batch` answers it per
item (`CheckDecision`, falsy, with `.approval`), and `filter_accessible` leaves
such items out, or keeps them or raises (`on_approval="include"` or `"raise"`).

## Filtering your own tables

When you keep your own copy of your organizations and resources, such as a
`docs` table or a vector store's chunks, `client.authz.filter()` asks Pontive
which of them a user, an agent or a service account may see, once, and gives
it as SQL for your own query (`POST /v1/resource-filters` on the authz host,
pontive-spec 60):

```python
from pontive import Pontive

client = Pontive()  # PONTIVE_SECRET_KEY from the environment

f = client.authz.filter({
    "subject": {"type": "user", "id": user_id},
    "action": "doc:read",
    "resource": {"type": "doc"},
    "context": {
        "identify_by": {"organizations": "external_id", "resources": "external_id"},  # name rows by your own ids
        "more_actions": ["doc:update"],                 # up to 5, each a column in `select`
    },
})

select, where, params = f.to_sql(
    dialect="postgres",                                 # or "mysql", "sqlite"
    paramstyle="format",                                # psycopg's %s; "numeric" for asyncpg's $1
    columns={"id": "d.id", "organization": "d.org_id", "ancestors": "d.ancestor_ids"},
    actions={"doc:update": "can_update"},
)
cur.execute(f"SELECT d.*, {select} FROM docs d WHERE {where}", params)
```

Every value is a parameter, `params` in the order of `select` then `where`;
a Postgres query with its own `$n` parameters first starts ours at
`param_start`. `paramstyle` is your driver's: `qmark` (`?`: sqlite3, the
default for SQLite), `format` (`%s`: psycopg, PyMySQL, mysqlclient, aiomysql,
asyncmy, the default for MySQL) or `numeric` (`$1`: asyncpg). Postgres has no
default, as `dialect` has none: a default would give another driver's
placeholders without a word. With `format`, a `%` in your column names is
written `%%`. On `AsyncPontive`, `await client.authz.filter(…)`. The answer is
`all`, `none`, or conditions on organizations, subtrees and resources, and the
helper renders each:

- **The columns it needs.** `id`, the row's Pontive id or `external_id`;
  `organization`, its organization's; `ancestors`, the ids of the resources
  above it, root side first (a `text[]` in Postgres, a JSON array in MySQL and
  SQLite). Where your copy names resources by **external id**, an ancestor is
  `type:external_id`, such as `folder:12`, because an external id is unique
  only within its type: a folder `12` and a project `12` are different
  ancestors. Pontive ids are unique, so they stay bare. A copy that keeps only
  a parent column gives `parent` and a `hierarchy`
  (`{"table", "id", "parent", "type"}`) instead, and the helper walks it with a
  recursive query. A condition whose column you did not give raises
  `ResourceFilterError`: the helper never admits more than the answer does.
- **Action columns are true or false.** Each of `actions` is written
  `(…) IS TRUE`, so a row whose organization or ancestors is `NULL` gets
  `false`, never `NULL`.
- **In MySQL, ids are compared as stored only in a binary collation.** Give
  the copy's id, organization and parent columns `utf8mb4_bin` (or
  `utf8mb4_0900_bin`): MySQL's default, `utf8mb4_0900_ai_ci`, ignores case and
  accents, so a filter for the organization `acct-7` would also admit the rows
  of `ACCT-7`, another organization. The helpers write no `COLLATE`, which
  would leave the column's index unused.
- **Suspended organizations are excluded for you.** When the answer is
  everything, it names the suspended organizations and the SQL leaves them
  out. If you keep each organization's status yourself, ask with
  `"context": {"exclude_suspended": False}` and exclude them in your own query.
- **Why a row is shown.** `f.explain({"id": …, "organization": …, "ancestors": […]})`
  names the entry that admits it, with its roles, or `None`; with an action,
  that action's filter. Why a row is not shown is `POST /v1/authz/explain`.
- **Keeping it.** An answer may be kept for its `max-age` (10 s). Pass it
  back as `previous` and Pontive answers `304` when nothing changed, which
  gives you the same filter: `client.authz.filter(request, previous=f)`.
  `ResourceFilter.from_answer(answer)` (from `pontive.management`) reads an
  answer you fetched some other way.

A filter decides what a list, a search or a retrieval shows. **Opening,
changing, deleting, sharing or exporting a row, and any tool an agent calls on
one, takes a live check** (`AuthorizationClient.check`), as a row may have
changed since the filter was made.

### SQLAlchemy

`pontive.sqlalchemy.to_sqlalchemy` (`pip install "pontive[sqlalchemy]"`,
SQLAlchemy 2.0 and later) gives the filter as SQLAlchemy expressions, for the
ORM or Core, sync or async: `where` for your `.where()`, and `select`, one
labeled boolean column per action. The columns are your model's attributes or
a table's columns, never strings:

```python
from sqlalchemy import select
from pontive.sqlalchemy import to_sqlalchemy

access = to_sqlalchemy(
    f,
    columns={"id": Doc.id, "organization": Doc.org_id, "ancestors": Doc.ancestor_ids},
    actions={"doc:update": "can_update"},
)
rows = session.execute(select(Doc, *access.select).where(Doc.title.contains(q), access.where)).all()
```

You name no dialect: the statement compiles for the engine that runs it,
Postgres, MySQL or SQLite, and any other raises `CompileError`. `ancestors`
is an `ARRAY` of text or a `JSONB` column in Postgres, a `JSON` column in
MySQL and SQLite; declare JSON with `none_as_null=True`, so that a row with no
list holds SQL `NULL`, not JSON `null`. In MySQL, the id, organization and
parent columns take `String(64, collation="utf8mb4_bin")`. A copy that keeps
only parents gives `"parent": Doc.parent_id` and
`hierarchy={"id": Folder.id, "parent": Folder.parent_id, "type": "folder"}`.
Every value is a parameter the statement holds, so SQLAlchemy's statement
cache reuses the SQL of filters of one shape, never their values.

### Django

`pontive.django.to_django` gives the filter as a `Q` for `.filter()` and a
dict of boolean expressions for `.annotate()`. The columns are field names,
with `__` paths through the model's forward relations (`"account__org"`):

```python
from pontive.django import to_django

access = to_django(
    f,
    model=Doc,
    columns={"id": "id", "organization": "org_id", "ancestors": "ancestor_ids"},
    actions={"doc:update": "can_update"},
)
docs = Doc.objects.filter(access.where).annotate(**access.select)  # each with .can_update
```

`ancestors` is a `JSONField` holding the list (Postgres, MySQL and SQLite) or,
in Postgres, an `ArrayField` of `TextField` or `CharField`. Django's own JSON
lookups cannot match one of several values in a list (`has_any_keys` matches
an object's keys, and on MySQL and SQLite finds nothing), so the SQL for each
database is written here, for the queryset's database when the query
compiles. In MySQL, the id, organization and parent fields take
`db_collation="utf8mb4_bin"`. A copy that keeps only parents gives
`"parent": "parent"` and
`hierarchy={"model": Folder, "id": "id", "parent": "parent", "type": "folder"}`,
whose table and columns are read from `Folder._meta`. `none` is
`Q(pk__in=[])`, which Django answers without a query, and `all` is `Q()`.

## Agent approvals

A customer can require a person's approval before an AI agent or a
third-party client (Claude, ChatGPT, Cursor) does an action: a permission, or
an API scope and through it an MCP tool. Pontive's check then answers
**approval required** with a link to a hosted page where the approver signs in
and approves or denies; the caller's retry is then allowed, once or for a
window the approver chooses.

**Action checks.** Pass `approval=` when your server is about to act. Only an
action check creates the request and spends an approval; any other check, a
batch or a listing never does.

```python
from pontive import ApprovalContext, ApprovalRequiredError, details_digest

try:
    authz.check(
        principal, "invoice_pay", ResourceRef("invoice", "res_inv42"),
        approval=ApprovalContext(
            summary="Pay invoice INV-0042, $2,500.00 to Globex",       # shown to the approver
            details_digest=details_digest({"invoice": "INV-0042", "amount": 2500}),  # binds a one-call approval
        ),
    )
except ApprovalRequiredError as err:
    # err.reason: approval_required, approval_denied, approval_expired, or a limit
    # err.request_id, err.approval_url, err.expires_at, err.retry_after
    # Answer 403 with err.body(): {"error": {"code", "approval_request_id", "approval_url", "retry_after"}}
    return JSONResponse(err.body(), status_code=403, headers=err.headers())
```

Retry the same check once approved: Pontive finds the request by what it is
bound to (caller, user, organization, action, resource, digest). An action
check always goes by token, so a third-party client's call meets its rules.

**Permissions in the token.** For a gated caller, a gated root or organization
permission leaves the token's `permissions` claim and is listed in
`approval_permissions`. `principal.has_permissions(...)` raises
`ApprovalRequiredError` for one, and `require_bearer(rs, permissions=[...])`
makes the action check on the token's organization, else on the root (its
`instance` claim; a token with neither fails closed with `approval_unavailable`): allowed, or
`403` `approval_required` with the URL.

**Tool gates.** A tool whose scope is in the token's `approval_scopes` is
gated. `require_tool` (or `rs.authorize_tool`) makes one check by token, with
the SHA-256 of the tool's arguments as canonical JSON (RFC 8785) and a summary.
When the MCP client declared URL-mode elicitation, `require_tool` asks it to
open the approval page, then checks once more; otherwise the tool's error names
the URL.

```python
rs = ResourceServer(
    issuer="https://acme.auth.us.pontive.app",
    resource="https://mcp.acme.com/mcp",
    metadata_fetch=MetadataFetch(api_id="api_…", credential=secret_key, management_url="https://api.us.pontive.com"),
    secret_key=secret_key,                   # holds sys:authz:check; default PONTIVE_SECRET_KEY
    tool_summaries={"write_file": lambda args: f"Write {args['path']}"},   # default "Call {tool title}"
)
```

These are the resource server's only calls besides its keys. Without a secret
key (or `authorization=AuthorizationClient(...)`), or without the API's id
(`api_id=`, or `metadata_fetch`'s), a gated call is refused with
`approval_unavailable`: never allowed.

**Asking first, from an agent (CIBA).** An agent acting for a user can ask
before it acts, through OpenID CIBA in poll mode:

```python
from pontive import CibaClient

ciba = CibaClient(issuer="https://acme.auth.us.pontive.app", client_id="agt_…", client_secret="…")
token = ciba.request_approval(
    login_hint="user_…", organization_id="org_…",     # or login_hint_token=<the user's access token>
    permission="invoice_pay", resource=ResourceRef("invoice", "res_inv42"),   # or api_scope=, tool=
    summary="Pay invoice INV-0042, $2,500.00 to Globex",
    binding_message="Pay INV-0042, $2,500",
    audience="https://api.acme.com", scopes=["invoices:write"],
)
```

It posts to `/oauth2/bc-authorize`, then polls the token endpoint
(`authorization_pending`; `slow_down` adds five seconds) until the person
approves, and returns the delegated token; a denial (`access_denied`) or expiry
(`expired_token`) raises `TokenEndpointError`. The approval is spent at the
API's action check, not by holding the token. `start`, `poll`,
`poll_until_decided` and `cancel` are the steps on their own;
`client_assertion=` replaces the secret for `private_key_jwt`.
A provider token's release is asked for by its connection instead,
`app_id="app_…", connection="google"`, with no `resource` and no
`details_digest`: the exchange that releases the token spends the approval.

## Provider tokens for agents

A user who connected their Google or Slack account to your app can let your
agent, or your MCP server, use it for them (pontive-spec 62). The token comes
from token exchange at the instance's auth domain, within what the admin's
ceiling on the connection and the user's delegation grant allow:

```python
from pontive import InteractionRequiredError, ProviderTokens

tokens = ProviderTokens(issuer="https://acme.auth.us.pontive.app", client_id="agt_…", client_secret="…")
try:
    google = tokens.get(                       # or await tokens.aget(...)
        subject_token=delegated_token,         # or delegation_id="dlg_…"; an API's backend: the user's token
        app_id="app_…",
        connection="google",
        scopes=["https://www.googleapis.com/auth/calendar.readonly"],
        purpose="Read Ann's calendar to prepare tomorrow's meeting",
    )
except InteractionRequiredError as err:
    print(err.reason, err.interaction_uri)     # send the user there, then call again
# google.access_token, google.scopes (everything the user granted), google.expires_at (None: never expires)
```

The client's credential decides who asks: an agent (`agt_…`) for a user who
delegated to it, or a registered API's backend service account (`sa_…`) for
the user whose token its API received. `InteractionRequiredError` means the
user must connect the account, connect it again, grant a scope
(`missing_scopes`), or have the release approved (`approval_required`, with
`approval_request_id`); its `interaction_uri` is the hosted page where they do
it. A denied or expired approval raises `ApprovalDeniedError`, any other
refusal `TokenEndpointError` with its OAuth code.

Releases are cached per client, in memory, for the same user, organization,
app, connection and scopes: until 60 seconds before the token expires and at
most 5 minutes, so a revoked delegation is seen within that. Concurrent gets
share one request. A released token cannot be recalled: it works at the
provider until it expires, and one with no expiry until the user disconnects.
The SDK never logs a token, and `repr` leaves it out.

In an MCP server, `pontive.mcp.elicit_interaction` sends the link to a client
that declared URL-mode elicitation and runs the tool once more; otherwise the
tool's error names the link (`interaction_tool_error` builds it):

```python
from pontive.mcp import elicit_interaction, require_tool

@server.tool()
@elicit_interaction
async def next_meeting(ctx: Context) -> str:
    principal = await require_tool(rs, ctx, "next_meeting")
    google = await tokens.aget(subject_token=principal.token, app_id="app_…", connection="google")
    ...
```

The MCP client never sees the provider token. On MCP 2026-07-28 a tool has no
back channel to elicit on, so there the tool's error names the link.

## Usage by token

Bill usage to the caller's Customer and record who used it: the member, the
agent acting for them, the third-party client a user's call came through, or
the service account that relayed it. `from_token` reads all of it from the
principal your resource server verified, never from a raw token. Its secret key
holds the `decision` role.

```python
import pontive

client = pontive.Pontive()   # PONTIVE_SECRET_KEY, a key with the decision role

principal = rs.verify(request_headers)

usage = client.usage.from_token(principal)
usage.track(transaction_id=request_id, event_type="llm_completion",
            properties={"model": "gpt-5", "input_tokens": 1830})

credits = client.entitlements.from_token(principal)
result = credits.consume("ai_credits", quantity=12, transaction_id=request_id)
if (refused := pontive.management.actor_limit_reached(result)) is not None:
    ...   # an actor limit refused: refused["actor_limit_id"], refused["source"], refused["used"]
elif not result["allowed"]:
    ...   # result["reason"]; result["warnings"] lists attribution billing dropped
credits.check("ai_credits")   # the same decision, recording nothing

# An agent's own token outside any organization, or an organization billed through another Customer
client.usage.from_token(principal, customer_id="cus_…")
```

**Who used**, by the token:

| Token | `actor` | `on_behalf_of` | `third_party_client_id` | `via` |
| --- | --- | --- | --- | --- |
| A user's, from your own app | the user | | | |
| A user's, from a third-party client | the user | | the client's `app_` id | |
| An agent's own | the agent, with its `agent_instance` | | | |
| Delegated to an agent | the agent, with `act.agent_instance` | the user | | |
| Relayed by a service account | the user | | the client's, when the user's token had one | the service account |
| A service account's own | the service account | | | |

`usage.attribution` is what is sent. A token outside the table is sent
unattributed.

**Who pays.** The `customer_id` you pass wins. Otherwise the token's
organization: `check` and `consume` name it as the `subject`, and billing
resolves its Customer inside the call; `track` looks the Customer up, since
ingest takes a `customer_id` only, from `GET /v1/entitlements/customer`,
cached for five minutes (an organization with none for 30 seconds). A token
with neither, or an organization with no Customer, raises
`CustomerUnresolvedError` (`code` `customer_unresolved`). The SDK never
creates a Customer: create it before its usage.

**Batches.** `track` queues the event and returns. A batch is sent when 500
events are queued, or a second after the first. A 429, a 5xx or no answer is
retried five times with backoff, honouring `Retry-After`, with the same
transaction ids, so a retry never counts twice. The `transaction_id` is yours,
fixed when the usage happened: the SDK never makes one up. Events ingest
rejects (`customer_not_found`, …), and a batch still failing after its retries,
go to `Pontive(on_usage_error=...)` as a `UsageDeliveryError` carrying the
events; without a handler they are logged. `client.usage.flush()` sends what is
queued now, as `client.close()`, leaving `with Pontive() as client:`, and
interpreter exit do.

`client.usage.track(transaction_id=..., customer_id="cus_…", event_type=...)`
sends an unattributed event for a Customer you name; a key with the
`usage_ingest` role is enough for it.

`consume` decides and records the usage in one step, idempotent on
`transaction_id`: a retry answers the first decision with `replayed: True`. A
`429 consume_busy` is retried after its `Retry-After`; one still busy after
the retries raises `ConsumeBusyError`, whose `retry_after` is in seconds, to
retry later with the same `transaction_id`.

**Actor limits.** A limit on a member, an agent or third-party clients denies
with `reason` `actor_limit_reached`, never an exception, and the decision's
`limit` is then the actor limit that refused: `actor_limit_id`, `source`
(`plan`, `manual` or `customer`), `target`, `counts`, `measure`, `allowance`
and `used` before the request. Otherwise `limit` is the metered feature's.
`pontive.management.actor_limit_reached(result)` and `metered_limit(result)`
read either off any decision, `client.billing.entitlements.check`'s and the
end user's `client.me.billing.check_entitlement`'s included. The vendor's
limits are `client.billing.actor_limits`; an end customer's, with their `me`
token, `client.me.billing.list_actor_limits`, `set_actor_limit` and
`delete_actor_limit`.

**Async.** `AsyncPontive` is the same, awaited: `await usage.track(...)`,
`await credits.consume(...)`. Its batches are sent by tasks on the running
event loop, so close the client before the loop ends, in a FastAPI lifespan for
instance:

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await client.close()
```

## Paid calls

A paid call asks once whether the caller may do it and whether it is paid
for, and consumes or holds in the same request. Its key holds the `decision`
role.

```python
from pontive import ApprovalContext, ResourceRef, details_digest
from pontive.management import AsyncPontive, DecisionCall

client = AsyncPontive()   # PONTIVE_SECRET_KEY, a key with the decision role

decision = await client.transactions.require_and_consume(
    principal,                                # what your resource server verified
    permission="invoice_pay",
    resource=ResourceRef("invoice", invoice_id),
    feature="ai_credits", quantity=12,
    transaction_id=request.headers.get("idempotency-key"),
    # The call this pays for: a replay of the transaction id must repeat it.
    call=DecisionCall("POST /invoices/{id}/pay", {"path": {"id": invoice_id}, "query": {}}),
    # What an approver sees, and the call's details that a one-call approval is bound to.
    approval=ApprovalContext(summary=f"Pay invoice {invoice_id}", details_digest=details_digest(body)),
)
# allowed here: a refusal raises

async with await client.transactions.require_and_hold(
    principal, permission="doc_read", resource=ResourceRef("doc", doc_id),
    lines=[{"feature": "llm_output_tokens", "quantity": 4000, "estimated": True}],
    transaction_id=request_id,
    call=DecisionCall("summarize", {"doc_id": doc_id}),
) as hold:
    answer = await model(...)
    await hold.settle([{"feature": "llm_output_tokens", "quantity": answer.output_tokens}])
```

- **Refusals raise,** each with the decision attached, never its explanation:
  `AuthorizationRefusedError` (a `BearerError` `403` `insufficient_permission`,
  with `reason` and `refused_side`), `ApprovalRequiredError` and its siblings,
  as under [Agent approvals](#agent-approvals), or `EntitlementRefusedError`
  (`reason`, `limit`; `to_response()` is the `402`
  `{"error": {"code": <reason>, "limit": …}}`). Any other refusal of the
  route raises the API's error as it is: `customer_unresolved` when neither
  the token's organization nor a `customer_id` names who pays.
  `pontive.management.decision_response(err)` is the answer for any of them,
  `422` for a transaction id billing will not replay, `429` for
  `consume_busy`, `503` when Pontive did not answer, `401` for a token the
  route did not verify, and `400` `invalid_request` for a `CallerError`
  included.
- **The caller's own mistakes.** A call its caller can fix raises
  `pontive.CallerError`, a `ValueError`, and nothing is asked: a
  `transaction_id` that is not 1 to 128 printable ASCII characters, or
  arguments RFC 8785 cannot canonicalize, such as a number out of range. Its
  `message` says what to change, in words the SDK wrote, and its cause what
  was found, for the log. Any other `ValueError` or `TypeError`, such as a
  decision without its permission, is the server's own. No answer, HTTP body
  or MCP tool error, ever carries an error's own text, which may quote what
  the caller sent or name the server's code: a `CallerError` answers its
  `message`, and any other error only that the call could not be decided. A
  function you give `pontive.fastapi.require_and_consume`,
  `require_and_hold` or a `pontive.mcp.ToolDecision` may raise a
  `CallerError` to tell the caller what to change; whatever else it raises is
  logged and answered `400` `invalid_request` "The call could not be decided
  as sent.", or the tool error `it could not be decided as sent`.
- **Scopes first.** `scopes=[...]` are tested against the token before
  anything is asked; a missing one is an `InsufficientScopeError`, a
  `BearerError` `403` `insufficient_scope` naming the scopes it lacks.
  `AuthorizationClient.check` tests them first too.
- **One request, always.** No answer is cached: a paid call always asks. The
  `transaction_id` is yours, one per call and resent on a retry; without one,
  `TransactionIdRequiredError` and nothing is asked. `consume_busy` is retried
  after its `Retry-After` up to `deadline` (10 seconds), then raises
  `ConsumeBusyError`.
- **The call it pays for.** `call` is required: a `DecisionCall`, or a
  `{"name": …, "arguments": …}` mapping. Its name is a tool's, or a route's
  method in uppercase, a space and its path template from the server's root,
  each parameter written `{name}`, as OpenAPI writes it; its arguments are the
  tool's as sent, or the route's details, by default
  `{"path": {...}, "query": {name: [values]}}`. Each decision sends
  `sha256:` and the hex SHA-256 of the RFC 8785 JSON of
  `{"call", "arguments"}` as `call_digest`, `pontive.call_digest(name,
  arguments)`, and the API the principal was verified for, its `audience`, as
  `audience`. Billing replays a transaction id only for the same call, within
  24 hours and at most 3 times: another call raises
  `IdempotencyKeyReusedError`, a late or fourth replay
  `IdempotencyKeyExhaustedError`, both `422` and both an
  `UnprocessableEntityError`. Nothing was consumed or held, and the call must
  not run until it is sent with a new transaction id.
- **Holds.** `require_and_hold` holds the worst case of `lines`, all or none,
  and returns a `DecisionHold`. `settle(lines)` records the actual usage and
  `release()` records nothing; both return at once and are sent in the
  background, retried until billing answers or the hold expires. One billing
  never took, or refused, goes to `Pontive(on_settle_error=...)` as a `SettleDeliveryError`;
  without a handler it is logged. A block that raises before settling releases
  the hold. A refusal by authorization releases the `transaction_id`'s hold,
  which a retry after a lost answer may have left held. `client.close()` sends
  what is left, as interpreter exit does.
- **Billing down.** When authorization allowed and billing did not answer
  (`503 entitlement_unavailable`), the call goes ahead only if billing's last
  answer for that Customer and every feature in this process said
  `on_unavailable` `allow`. The decision then has `entitlement` None and
  `entitlement_unavailable` true, and its usage is recorded in the background
  once billing answers, by billing's record-only consume, which records
  without deciding, with the call's `call_digest`: under the same
  transaction id in consume mode, and in
  hold mode one per settled line under `{transaction_id}:{n}`, the id a settle
  of the n-th held line gives its event, the first held line of its feature
  not yet taken. A write that landed after all, a consume or a hold later
  settled or expired, answers those events, so the usage never counts twice.
  Once every line is recorded, a hold that may have landed is released by its
  transaction id, so it never expires at its held amounts; a line billing
  refuses goes to `on_settle_error` as `record_only`, and the hold is then
  left to expire. A feature never answered is refused with
  `EntitlementUnavailableError`.

`Pontive` is the same, without `await`. `client.transactions.authorize(body)` is the
route itself.

**FastAPI.** `require_and_consume` and `require_and_hold` in `pontive.fastapi`
are dependencies that verify the token and decide before the route runs, with
the `Idempotency-Key` header as the transaction id unless you map it. A held
route sets `request.state.usage` to its settle lines, settled once it has
answered; with no usage, a route that raises or answers 400 or more releases
the hold, and any other answer settles the held lines, the worst case, as
pontkit's Express adapter and pontive-go do. `summary` and `details` make the
approval context. The call is the route's, `route_call(request)`: its method
and path template, a mount's prefix included and `{id:path}` written `{id}`,
with its path parameters, percent-decoded, and its query, decoded with each
name's values in order; `call_arguments`, which may be async, puts your own
in their place, such as the body. `add_resource_server` answers the refusals,
`422` with `idempotency_key_reused` or `idempotency_key_exhausted` among
them, and records the status each route answers.

```python
pay = require_and_consume(rs, client.transactions, permission="invoice_pay",
                          resource=lambda request: ResourceRef("invoice", request.path_params["id"]),
                          feature="ai_credits", quantity=12, details=lambda request: request.json())

@app.post("/invoices/{id}/pay", dependencies=[Depends(pay)])
async def pay_invoice(id: str): ...
```

**MCP servers.** A per-tool map decides each paid tool before it runs. The
call is the tool's name and its arguments as the client sent them, which are
also the approved details; mcp 1 keeps no copy of them, so there the
arguments the tool is called with stand in. The transaction id is the map's
`transaction_id` when it gives one, else the call's `idempotency_key`
argument when it is a string, else `{h}:{id}`, `h` the first 32 lowercase hex
characters of the SHA-256 of the `Mcp-Session-Id` and `id` the call's
JSON-RPC id, a string's value or a number as sent:
`session_transaction_id(session_id, request_id)` in `pontive.management`. The
session id is hashed whatever its length, since MCP bounds none and a
transaction id holds at most 128 characters: agentgateway's run to 228. A
stateless server has no session id, so declare `idempotency_key: str | None
= None` on each paid tool: a call with neither is not run, and its error
asks for one. An approval asks the client to open the approval page, as
`require_tool` does; a refusal is the tool's error, naming the reason: `The
tool "pay_invoice" was not run: limit reached for this agent (496 of 500
ai_credits).` A key billing will not replay is one too: `…was not run: its
idempotency key was already used for a different call
(idempotency_key_reused); call again with a new key.` A held tool settles
what it reports with `report_usage`; one that reports nothing is settled at
its held lines, the worst case, when it returns, and one that raises or
returns an error result releases its hold.

```python
from pontive.mcp import ToolDecision, ToolDecisions, report_usage

paid = ToolDecisions(client.transactions, {
    "pay_invoice": ToolDecision(permission="invoice_pay",
                                resource=lambda args: ResourceRef("invoice", args["invoice_id"]),
                                feature="ai_credits", quantity=12),
    "summarize": ToolDecision(permission="doc_read",
                              resource=lambda args: ResourceRef("doc", args["doc_id"]),
                              lines=[{"feature": "llm_output_tokens", "quantity": 4000, "estimated": True}]),
})

@server.tool()
@paid
async def summarize(doc_id: str, ctx: Context, idempotency_key: str | None = None) -> str:
    answer = await model(doc_id)
    report_usage([{"feature": "llm_output_tokens", "quantity": answer.output_tokens}])   # settles the hold
    return answer.text
```

## Metered LLM calls

`pontive.ai` meters the calls your app makes through the provider's own SDK:
an HTTP client for `anthropic` and `openai`, shared by every request, and a
binding per request that says who pays and who used. Holds, settles and
releases go through `client.transactions`' queue, and the client's key needs
what a consume needs (`sys:meter:ingest` and `sys:billing:check`).

```python
import anthropic, openai, pontive

client = pontive.Pontive()
claude = anthropic.Anthropic(http_client=pontive.ai.http_client())
gpt = openai.OpenAI(http_client=pontive.ai.http_client())

with client.ai.from_token(principal).bind(preset="ai_credits_starter"):
    try:
        message = claude.messages.create(model=model, max_tokens=1024, messages=messages)
    except Exception as err:
        refused = pontive.MeteredCallRefusedError.from_error(err)
        if refused is None:
            raise
        return out_of_credits(refused.reason, refused.limit)   # the provider was never called
```

`AsyncAnthropic` and `AsyncOpenAI` take `pontive.ai.async_http_client()`, bound
by an `AsyncPontive`'s `client.ai`. The binding is a context variable, so it
follows the request into threads and asyncio tasks, and concurrent requests
keep their own.

- **What is metered.** `POST` to a path ending `/messages`,
  `/chat/completions`, `/responses` or `/embeddings`, under any base URL, so
  Azure OpenAI and gateways that speak those APIs too. Everything else passes
  through. A call on those paths that cannot be metered, outside a binding or
  with a body that is not a JSON object naming a model, is sent with a
  warning logged once, or refused with `UnmeteredCallError` by
  `http_client(strict=True)`.
- **One blocking call.** Each attempt holds a line for every feature the
  binding names: the input at an estimate (UTF-8 bytes ÷ 3, plus
  `estimate_part_tokens`, 1,600, per image, file or audio part), marked
  `estimated`; cached input and cache writes at 1, marked `estimated`, since
  billing settles only a line the hold has; the output at `max_tokens`
  (`default_max_output_tokens`, 4,096, when unset); requests at 1. The hold
  carries `estimate_margin`, `count_margin` (0.5). Only when billing refuses
  for an amount, or answers `near_limit`, is the input counted by the
  provider's free count endpoint and held again with the count
  (`count_tokens="near_limit"`; `"always"` or `"never"`). A count at or
  above a refused estimate is not held again. Chat Completions, Embeddings
  and requests Anthropic cannot count keep the estimate; a count endpoint
  that answers `404` or `405` is not asked again.
- **Refused** is `MeteredCallRefusedError`, an `EntitlementRefusedError`, with
  `reason`, `limit`, `feature`, `warnings`, `transaction_id` and billing's
  `decision`. It is raised through the provider's SDK as one of its own
  errors too, which the SDK passes on without retrying it; `from_error`
  finds it where a wrapping library leaves it, in the cause or context.
  `decision_response(err)` and `to_response()` answer `402`, or `503` for
  `entitlement_unavailable`, `429` for `hold_limit_reached`.
- **Settled off the response path.** The answer is handed back untouched as
  it arrives and read on the way: a streamed Chat Completions call gets
  `stream_options.include_usage`, and its usage chunk is passed through. Once
  the body ends, the hold is settled from the usage, one line per feature
  with a non-zero quantity, or released on a non-2xx answer or a network
  failure, in the background. A stream cut short settles its last usage, or
  the input as held plus one output token per content delta; what it never
  reported is marked `estimated`. One line of the hold and one of the
  settle carry `call: true`, which the template's `llm_calls` meter counts,
  so a call that recorded no tokens is not a call.
- **Retries.** A retry of a failed attempt, told by its method, URL and
  body, holds again under the call's transaction id once the failed
  attempt's release has landed, and under `{id}-r{n}` while it is on its
  way. Each call's transaction id is `llm_` and a new UUID unless the
  binding names one (`transaction_id`, at most 120 printable ASCII
  characters: the n-th call of the binding is `{transaction_id}.{n}`; a
  function is given each call's `pontive.ai.MeteredRequest`).
- **Billing down** applies each feature's last `on_unavailable`, as paid calls
  do; when all allow, the call goes ahead and its usage is recorded once
  billing answers, one record-only consume per settle line under
  `{transaction_id}:{n}`, as a hold-mode paid call's is, the call marker
  included, then the hold that may have landed released. Otherwise the hold
  whose answer was lost is released by its transaction id.

`bind(feature=...)` takes one feature for every input and output token, or
`{"input": ..., "output": ..., "cached_input": ..., "cache_write": ..., "requests": ...}`,
where cached input and cache writes with no feature of their own are settled
as input, and `requests` is one per call. `preset="ai_credits_starter"` is
the AI starter template's four token features, and `feature` merges over it:
`bind(preset="ai_credits_starter", feature={"requests": "ai_requests"})` adds
the template's request count. With the `key_prefix` the template was rendered
with, the preset's features and the `llm_call` event type are
`{key_prefix}_{key}`, less one trailing underscore of the prefix, as billing
renders them. `client.ai.for_customer("cus_…", actor=...)` bills a
Customer by id. To keep a provider SDK's own client settings, wrap only its
transport: `pontive.ai.transport()` (an `httpx2` one, which the current
`anthropic` package requires; it wraps an `httpx` one too).

## Manage your instance

```python
import pontive

client = pontive.Pontive()  # PONTIVE_SECRET_KEY from the environment

user = client.users.create({"email": "ada@example.com", "name": "Ada Lovelace"})
org = client.organizations.create({"name": "Analytical Engines", "owners": [user["id"]]})

for u in client.users.list(search="ada"):   # iterates across pages
    print(u["id"], u["email"])

page = client.users.list(limit=50)           # or one page at a time
page.data, page.has_next_page(), page.next_page()
```

`AsyncPontive` is the same for asyncio: `await client.users.get(...)`, and a
list is awaited for its first page or walked with `async for`.

- **Credentials.** `secret_key` (the instance's `pontive_sk_…` key, which names
  its instance and region), `token` (a string or a function), or
  `client_credentials=ClientCredentials(...)` with `issuer` (a service
  account's, exchanged and cached). The region picks
  `https://api.{region}.pontive.com` and the `authz.` and `ingest.` hosts beside
  it; `management_url` overrides it.
- **Shape.** Namespaces and methods follow the API's namespaces and operation
  ids: `client.users.list_sessions`, `client.billing.invoices.get_pdf`,
  `client.authn.password_policy.update`. Bodies are dicts, results are dicts, both
  typed with the TypedDicts in `pontive.management.types`. Query and header
  parameters are keyword arguments.
- **Null.** A field the API may answer null is typed `T | None`. In a request
  body, a field is `T | None` only where null clears something, as on an
  update: a key left out keeps what the API has and `None` sends null, which
  clears it: `client.agents.update(agent_id, {"jwks_uri": None})`. Any other
  optional field is a key you set or leave out.
- **Retries.** A 429, a 5xx or a network failure is retried twice with backoff,
  honouring `Retry-After`, when the call is safe to repeat: any method but
  `POST`, or a `POST` that takes an idempotency key, which the client sets for
  you (`request_options={"idempotency_key": ...}` to choose it).
- **Errors.** A refusal raises `pontive.management.APIError`, a subclass per
  status (`NotFoundError`, `ConflictError`, `RateLimitError`, …), with `code`,
  `details` and `request_id`. No answer at all is `APIConnectionError`. Actor
  limits' refusals have their own: `ActorLimitConflictError`,
  `ActorLimitQuotaReachedError` and `ActorLimitFromPlanError` (409),
  `ActorLimitNotAllowedError` and `ActorLimitNotEditableError` (403),
  `ActorLimitTargetInvalidError` and `ActorLimitMeasureUnsupportedError`
  (422). An install past an installed-agent limit raises
  `InstalledAgentLimitReachedError` (409), and a catalog import whose
  `effective_at` would leave a rate series unpriced
  `EffectiveAtBeforeRatesError` (422).
- **Headers.** `request_options={"on_response": callback}` sees each response,
  for a header such as the `ETag` an `if_match=` update needs.
- **Billing** is typed like the rest: `client.billing.customers.create({"name":
  "Acme"})` takes a `CreateCustomerRequest` and returns a `Customer`
  (TypedDicts).
The client is generated from the management API's OpenAPI documents;
`pontive/management/_generated` is not edited by hand.

### Agents priced by how many are installed

A subscription in quantity mode `agents` bills the distinct agents installed
in a customer's organization that its `agents` filter counts, raised to `min`
and capped at `max`: `definer` `instance`, `organization` or `any`, with
`keys`, at most 20, naming instance agents by their key. Each filter with a
`max` caps installs too: billing writes it to the organization as its
`billing` installed-agent limit, and lists it as `agent_limits` in the
Customer's access. An instance admin or your backend sets `manual` limits.

```python
from pontive.management import InstalledAgentLimitReachedError, agent_limits_reached

client.billing.packages.create({
    "key": "team", "name": "Team", "rate_card_id": "rc_…",
    "subscriptions": [{"product_id": "prod_agents", "quantity": {
        "mode": "agents", "agents": {"definer": "instance", "keys": ["research"]}, "max": "10"}}],
})
client.billing.customers.get_access("cus_…")["agent_limits"]   # [{"agents": {...}, "limit": 10}]

client.organizations.replace_agent_limits(org, "manual", {"limits": [
    {"agents": {"definer": "any"}, "limit": 25},
]})
limits = client.organizations.get_agent_limits(org)   # an org member's agent-read token may read it
for entry in limits["agent_limit_effective"]:
    print(f"{entry['count']} of {entry['limit']}")      # 4 of 10
if agent_limits_reached(limits, definer="instance", key="research"):
    ...   # one more research agent would pass a limit: disable Install

try:
    client.organizations.create_agent_installation(org, {"agent_id": "agt_…"})
except InstalledAgentLimitReachedError as err:
    err.agents, err.limit   # {"definer": "instance", "keys": ["research"]}, 10
```

An organization's creation of its own agent, and a resume, are refused the
same way; lowering a limit removes no installation. `agent_filter_counts(agents,
definer=..., key=...)` says whether a filter counts an agent, as an
installation's `definer` and `agent_key` name it. `QuantityMode`,
`AgentDefiner` and `AgentLimitSource` type the values.

### Catalog templates

Billing renders catalog templates, such as `ai_credits_starter`: prepaid AI
credits over token meters priced per model, with a free plan, a per-seat plan
and an agents add-on. Import one by reference: name the template, its version
and its parameters, and billing renders it and imports what it rendered, so the
document never passes through your code. `mode` `create_only` adds what the
catalog lacks and reports everything else as a conflict, so a template never
changes what you have.

```python
for template in client.billing.catalog.templates.list():
    print(template["key"], template["version"], [p["key"] for p in template["parameters"]])

template = {"key": "ai_credits_starter", "parameters": {"key_prefix": "acme", "agent_price": "25"}}
plan = client.billing.catalog.import_({"template": template, "mode": "create_only"})  # a dry run, the latest version
# plan["template"] echoes the version billing rendered and every parameter, defaults resolved.
if not plan["conflicts"]:
    client.billing.catalog.import_({
        "template": {**template, "version": plan["template"]["version"]},
        "mode": "create_only",
        "dry_run": False,
    })
```

An apply that is not a dry run must name `template["version"]`, so what the
dry run planned is what applies, whatever billing release comes between. Each
parameter left out takes its default.

Billing records every applied import of a template, and
`templates.list_imports(key)` lists them, newest first, each with the
parameters it was rendered with. To update to a newer version, apply it with
the newest record's parameters for your key prefix: defaults in place of your
own markup or credit price would reprice every model.

```python
previous = next(
    r for r in client.billing.catalog.templates.list_imports("ai_credits_starter") if r["key_prefix"] == "acme"
)
update = {"key": "ai_credits_starter", "parameters": previous["parameters"]}
plan = client.billing.catalog.import_({"template": update})  # mode apply, a dry run of the latest version
client.billing.catalog.import_({"template": {**update, "version": plan["template"]["version"]}, "dry_run": False})
```

`templates.get_version(key, version)` reads one version's parameters, the
latest or an older one: a preview or an import naming an older version takes
that version's parameters and refuses any other. A released version is never
removed, but applying an older one is no rollback: it only appends its prices
from `effective_at`, and models a newer version added stay.

`effective_at` is when changed rates start, now when left out. One that would
leave a rate series unpriced, for a template any `effective_at` before the
first of its version's month on a rate card priced earlier, raises
`EffectiveAtBeforeRatesError` (`422 effective_at_before_rates`), on a dry run
too. A future `effective_at` schedules the change: until then, a model new in
the version is priced at the rate card's default rate.

`templates.preview(key, body)` still answers the document, headed by
`"template": {"key", "version", "parameters"}`, to read or edit before
importing it as `document`; with no body it renders the latest version at its
defaults. An unknown template or version is `NotFoundError`
(`template_not_found`); a parameter out of its bounds is
`UnprocessableEntityError` (`template_parameters_invalid`), with one `details`
entry per parameter. The async client is the same with `await` and
`async for`. Meter LLM calls against a catalog rendered with a key prefix with
the same prefix: `bind(preset="ai_credits_starter", key_prefix="acme")`.

### The platform API

`pontive.Platform()` (and `AsyncPlatform()`) calls `api.pontive.com`: your
workspace, its projects, instances, members, invitations, domains and
webhooks, and each instance's secret keys. It takes a **workspace secret key**
(`pontive_wsk_…`, for CI, Terraform and provisioning) or a **personal access
token** (`pontive_pat_…`, for your own scripts), from `workspace_key=` /
`token=` or `PONTIVE_WORKSPACE_KEY` / `PONTIVE_ACCESS_TOKEN`. Either reaches
one workspace, with its role there.

```python
platform = pontive.Platform()
instance = platform.instances.create({"project_id": "proj_…", "environment": "sandbox", "name": "preview-42"})
key = platform.instances.create_secret_key(instance["id"], {"name": "ci", "role": "developer"})
client = pontive.Pontive(secret_key=key["value"])  # that instance's management API
```

`platform_url=` / `PONTIVE_PLATFORM_URL` points it at another installation.

**Upgrading a project to b2b.** A `b2c` project is upgraded to `b2b` once,
never back, by a workspace owner or admin. `preview_upgrade` returns the new
charges in figures and a token valid 15 minutes; show them, then `upgrade` with
that token. Each refusal is a `ConflictError` of its own class:

```python
from pontive.platform import OrganizationLimitExceededError, PreviewStaleError, TenancyModeB2BError

preview = platform.projects.preview_upgrade("proj_…")
# preview["charges"]: b2b_project a month, b2b_project_prorated for the rest of
# the billing period to b2b_project_prorated_until, b2b_project_recurring after.
try:
    project = platform.projects.upgrade("proj_…", {"token": preview["token"]})
except PreviewStaleError:
    ...  # the figures moved or the token expired: preview again
except OrganizationLimitExceededError:
    ...  # an instance is over the plan's organization cap: change plan first
except TenancyModeB2BError:
    ...  # already b2b
```

## Environment

The variables every Pontive SDK reads, so docs read the same in every language.
A value passed in code always wins.

| Variable | Read by |
| --- | --- |
| `PONTIVE_ISSUER` | `ServerAuth` |
| `PONTIVE_CLIENT_ID` | `ServerAuth` |
| `PONTIVE_CLIENT_SECRET` | `ServerAuth` |
| `PONTIVE_SESSION_SECRET` | `ServerAuth` |
| `PONTIVE_SECRET_KEY` | `Pontive`, `AsyncPontive` |
| `PONTIVE_INSTANCE_ID` | `Pontive`, `AsyncPontive`: sent as `X-Pontive-Instance-ID` |
| `PONTIVE_MANAGEMENT_URL`, `PONTIVE_REGION` | `Pontive`, `AsyncPontive`: where the management API is |

The SDK reads the process environment only. To load a `.env` file, use
python-dotenv or your framework's settings.

## Design notes

- **Dependencies.** `httpx` gives one API for sync and async HTTP, and a
  `MockTransport` for tests. `joserfc` does JWS, JWE and JWK in one library,
  depends only on `cryptography`, is typed, and takes an explicit algorithm list
  on every call. PyJWT has no JWE (sealing would need a second library);
  python-jose is unmaintained; authlib brings a whole OAuth framework.
- **One protocol implementation.** Every HTTP exchange is written once, as a
  generator that yields requests; the sync and async methods only drive it. They
  cannot drift apart.
- **Sealing.** JWE compact, `dir` + `A256GCM`, keyed by the SHA-256 of
  `session_secret`, with `iat` and `exp`. The same format and payload as
  `@pontive/server`, so a Python app and a Node app sharing a domain, cookie name
  and secret read each other's sessions.
- **Refresh.** One refresh per refresh token in flight per process (threads
  wait on the first; coroutines share one task), and its result handed to late
  requests still holding the old cookie for 30 seconds. Across replicas the
  auth server's reuse grace covers the race. A `4xx` signs out; a network error
  or `5xx` keeps the session for the next request.
- **Keys.** Cached ten minutes; an unknown `kid` refetches the set at most once
  per 30 seconds, so a rotation is picked up at once. Keys that went stale while
  the issuer is unreachable keep verifying.

Not in this SDK, by design: `@pontive/server`'s **keyless mode** (it provisions an
unclaimed instance from inside a Node dev server). A Python app runs
`npx pontive@latest init` in its project directory and loads the variables it
writes to `.env.local`.


## Examples

[`examples/`](examples): an API with FastAPI, sign-in with Flask, sign-in with
Django in one file. Each says how to run it.

## Development

```sh
uv sync
uv run pytest
uv run ruff check src tests examples && uv run ruff format --check src tests examples
uv run mypy
# The resource filter adapters on Postgres and MySQL as well as SQLite:
RESOURCE_FILTERS=1 POSTGRES_URL=postgresql://… MYSQL_URL=mysql://… \
  uv run pytest tests/test_resource_filter_sqlalchemy.py tests/test_resource_filter_django.py
```

Commits follow Conventional Commits; release-please opens the release PR.

## License

MIT
