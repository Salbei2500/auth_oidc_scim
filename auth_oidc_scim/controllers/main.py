import json
import logging

import psycopg2
from werkzeug.exceptions import BadRequest

from odoo import SUPERUSER_ID, Command, http, models
from odoo.exceptions import AccessError, RedirectWarning, UserError, ValidationError
from odoo.fields import Domain
from odoo.http import request

from ..scim_protocol import (
    ERROR_SCHEMA,
    GROUP_SCHEMA,
    LIST_SCHEMA,
    USER_SCHEMA,
    ScimError,
    apply_patch,
    parse_filter,
)

_logger = logging.getLogger(__name__)

BASE = "/scim/v2"
MAX_RESULTS = 200
ROUTE = {"type": "http", "auth": "public", "csrf": False, "save_session": False}


def _response(data, status=200, headers=None):
    body = "" if data is None else json.dumps(data)
    return request.make_response(
        body,
        headers=[("Content-Type", "application/scim+json"), *(headers or [])],
        status=status,
    )


def _error(status, detail, scim_type=None):
    data = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        data["scimType"] = scim_type
    headers = [("WWW-Authenticate", "Bearer")] if status == 401 else None
    return _response(data, status, headers)


def _body():
    try:
        data = json.loads(request.httprequest.get_data(as_text=True))
    except (ValueError, BadRequest):
        data = None
    if not isinstance(data, dict):
        raise ScimError(400, "Invalid JSON", "invalidSyntax")
    return data


def _get(data, name, default=None):
    return next((v for k, v in data.items() if k.lower() == name.lower()), default)


def _bool(value):
    # Entra ID sends "True" / "False" as strings
    if isinstance(value, str):
        return value.lower() == "true"
    return bool(value)


def _primary(items):
    items = [i for i in items or [] if i.get("value")]
    best = next((i for i in items if _bool(i.get("primary"))), None)
    return (best or (items[0] if items else {})).get("value") or False


def _meta(record, kind):
    return {
        "resourceType": kind,
        "created": record.create_date.isoformat(timespec="seconds") + "Z",
        "lastModified": record.write_date.isoformat(timespec="seconds") + "Z",
        "location": f"{request.httprequest.url_root.rstrip('/')}{BASE}/{kind}s/{record.id}",
    }


def _like(value):
    """Case insensitive equality."""
    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _domain(expression, mapping):
    domain = Domain.TRUE
    for attr, op, value in parse_filter(expression) if expression else []:
        if attr not in mapping:
            raise ScimError(400, f"Cannot filter on {attr}", "invalidFilter")
        field, kind = mapping[attr]
        if op == "pr":
            domain &= Domain(field, "!=", False)
        elif kind == "id":
            domain &= Domain(field, "=", int(value) if str(value).isdigit() else 0)
        elif kind == "bool":
            domain &= Domain(field, "=", _bool(value))
        elif kind == "exact" and op == "eq":
            domain &= Domain(field, "=", value)
        else:
            pattern = {"eq": "{}", "co": "%{}%", "sw": "{}%"}[op]
            domain &= Domain(field, "=ilike", pattern.format(_like(value)))
    return domain


class ScimUsers:
    model = "res.users"
    mapping = {
        "id": ("id", "id"),
        "username": ("login", "text"),
        "externalid": ("scim_external_id", "exact"),
        "displayname": ("name", "text"),
        "emails": ("email", "text"),
        "emails.value": ("email", "text"),
        "active": ("active", "bool"),
    }

    def __init__(self, env, endpoint):
        self.env, self.endpoint = env, endpoint
        self.records = env[self.model].with_context(active_test=False)

    def scope(self):
        return Domain("scim_endpoint_id", "=", self.endpoint.id) & Domain(
            "scim_deleted", "=", False
        )

    def dump(self, user):
        data = {
            "schemas": [USER_SCHEMA],
            "id": str(user.id),
            "externalId": user.scim_external_id or None,
            "userName": user.login,
            "displayName": user.name,
            "name": {
                "formatted": user.name,
                "givenName": user.scim_given_name or None,
                "familyName": user.scim_family_name or None,
            },
            "emails": [{"value": user.email, "type": "work", "primary": True}]
            if user.email
            else [],
            "phoneNumbers": [{"value": user.phone, "type": "work"}] if user.phone else [],
            "title": user.partner_id.function or None,
            "preferredLanguage": (user.lang or "").replace("_", "-") or None,
            "active": user.active,
            "groups": [
                {"value": str(g.id), "display": g.display_name_scim}
                for g in user.scim_group_ids
            ],
            "meta": _meta(user, "User"),
        }
        return {k: v for k, v in data.items() if v is not None}

    def _values(self, data, old=None):
        vals = {}
        old = old or {}
        login = _get(data, "userName")
        if not login or not isinstance(login, str):
            raise ScimError(400, "userName is required", "invalidValue")
        vals["login"] = login.strip()

        name = _get(data, "name") or {}
        old_name = old.get("name") or {}
        given, family = _get(name, "givenName"), _get(name, "familyName")
        vals["scim_given_name"] = given or False
        vals["scim_family_name"] = family or False
        full = " ".join(filter(None, [given, family]))
        display, formatted = _get(data, "displayName"), _get(name, "formatted")
        if old:  # PATCH / PUT: use whatever actually changed
            if display and display != old.get("displayName"):
                vals["name"] = display
            elif formatted and formatted != old_name.get("formatted"):
                vals["name"] = formatted
            elif full and (given, family) != (
                old_name.get("givenName"),
                old_name.get("familyName"),
            ):
                vals["name"] = full
        else:
            vals["name"] = display or formatted or full or vals["login"]

        keys = {k.lower() for k in data}
        if "externalid" in keys:
            vals["scim_external_id"] = _get(data, "externalId") or False
        if "emails" in keys:
            vals["email"] = _primary(_get(data, "emails"))
        elif not old and "@" in vals["login"]:
            vals["email"] = vals["login"]
        if "phonenumbers" in keys:
            vals["phone"] = _primary(_get(data, "phoneNumbers"))
        if "title" in keys:
            vals["function"] = _get(data, "title") or False
        lang = (_get(data, "preferredLanguage") or "").replace("-", "_")
        if lang:
            installed = [code for code, _name in self.env["res.lang"].get_installed()]
            match = next(
                (c for c in installed if c == lang),
                next((c for c in installed if c.split("_")[0] == lang), None),
            )
            if match:
                vals["lang"] = match
        if "active" in keys and _get(data, "active") is not None:
            vals["active"] = _bool(_get(data, "active"))
        return vals

    def _oauth_values(self, vals, user=None):
        source = self.endpoint.oauth_uid_source
        field = {"externalId": "scim_external_id", "userName": "login", "email": "email"}
        subject = vals.get(field[source])
        if subject is None and user:
            subject = user[field[source]]
        if not subject:
            raise ScimError(400, f"{source} is required", "invalidValue")
        provider = self.endpoint.provider_id
        result = {"oauth_provider_id": provider.id, "oauth_uid": subject}
        if user and (user.oauth_uid != subject or user.oauth_provider_id != provider):
            result["oauth_access_token"] = False
        return result

    def _guard(self, user):
        if user._scim_is_protected(self.endpoint):
            raise ScimError(403, "This account is protected", "mutability")

    def create(self, data):
        vals = self._values(data)
        existing = self.records.search([("login", "=ilike", _like(vals["login"]))])
        if existing:
            user = existing[0]
            revive = user.scim_deleted and user.scim_endpoint_id == self.endpoint
            adopt = self.endpoint.link_existing_users and not user.scim_endpoint_id
            if len(existing) > 1 or not (revive or adopt):
                raise ScimError(409, "userName already exists", "uniqueness")
            self._guard(user)
            active = vals.pop("active", True)
            vals["active"] = True
            vals.update(self._oauth_values(vals, user))
            vals.update(scim_endpoint_id=self.endpoint.id, scim_deleted=False)
            user.write(vals)
        else:
            # Odoo cannot create archived users: create first, then deactivate
            active = vals.pop("active", True)
            vals.update(self._oauth_values(vals))
            group = "base.group_portal"
            if self.endpoint.default_user_type == "internal":
                group = "base.group_user"
            vals.update(
                scim_endpoint_id=self.endpoint.id,
                company_id=self.endpoint.company_id.id,
                company_ids=[Command.set(self.endpoint.company_id.ids)],
                group_ids=[Command.set(self.env.ref(group).ids)],
            )
            user = self.records.with_context(no_reset_password=True).create(vals)
        user._scim_sync_groups()
        if not active:
            self._deactivate(user)
        return user

    def update(self, user, data):
        active = _get(data, "active")
        deactivate = active is not None and not _bool(active)
        if user._scim_is_protected(self.endpoint):
            # Revoking access must always work, everything else is refused.
            if not deactivate or user._scim_is_builtin():
                self._guard(user)
            self._deactivate(user)
            return
        vals = self._values(data, old=self.dump(user))
        vals.update(self._oauth_values(vals, user))
        vals.pop("active", None)
        # Write only real changes: rewriting e.g. the login notifies the user.
        changed = {}
        for name, value in vals.items():
            current = user[name]
            if isinstance(current, models.BaseModel):
                current = current.id
            if (current or False) != (value or False):
                changed[name] = value
        if changed:
            user.write(changed)
        if deactivate:
            self._deactivate(user)
        elif active is not None and not user.active:
            user.write({"active": True})

    def _deactivate(self, user):
        """Archive the user and end everything that keeps them signed in."""
        user.scim_session_epoch += 1
        if user.api_key_ids:
            user.api_key_ids._remove()
        if user.active or user.sudo().oauth_access_token:
            user.write({"active": False, "oauth_access_token": False})

    def delete(self, user):
        """Deprovision: archive, never delete (business records point to users)."""
        self._guard(user)
        user.scim_group_ids = [Command.clear()]
        user._scim_sync_groups()
        self._deactivate(user)
        user.scim_deleted = True


class ScimGroups:
    model = "scim.group"
    mapping = {
        "id": ("id", "id"),
        "displayname": ("display_name_scim", "text"),
        "externalid": ("external_id", "exact"),
        "members": ("user_ids", "id"),
        "members.value": ("user_ids", "id"),
    }

    def __init__(self, env, endpoint):
        self.env, self.endpoint = env, endpoint
        self.records = env[self.model].with_context(active_test=False)

    def scope(self):
        return Domain("endpoint_id", "=", self.endpoint.id)

    def dump(self, group):
        data = {
            "schemas": [GROUP_SCHEMA],
            "id": str(group.id),
            "displayName": group.display_name_scim,
            "members": [
                {"value": str(u.id), "display": u.name}
                for u in group._members()
                if not u.scim_deleted
            ],
            "meta": _meta(group, "Group"),
        }
        if group.external_id:
            data["externalId"] = group.external_id
        return data

    def _values(self, data):
        name = _get(data, "displayName")
        if not name:
            raise ScimError(400, "displayName is required", "invalidValue")
        vals = {"display_name_scim": name}
        keys = {k.lower() for k in data}
        if "externalid" in keys:
            vals["external_id"] = _get(data, "externalId") or False
        if "members" in keys:
            refs = {str(m.get("value")) for m in _get(data, "members") or []}
            ids = [int(r) for r in refs if r.isdigit()]
            users = ScimUsers(self.env, self.endpoint)
            found = users.records.search(users.scope() & Domain("id", "in", ids))
            if len(found) != len(refs):
                raise ScimError(400, "Unknown member", "invalidValue")
            vals["user_ids"] = [Command.set(found.ids)]
        return vals

    def _check_unique(self, vals, group_id=0):
        """Groups are identified by externalId, their names may change or swap.
        Without externalId the name is the only identifier."""
        if vals.get("external_id"):
            field, label = "external_id", "externalId"
        elif not group_id:
            field, label = "display_name_scim", "displayName"
        else:
            return
        domain = self.scope() & Domain(field, "=", vals[field])
        if self.records.search_count(domain & Domain("id", "!=", group_id)):
            raise ScimError(409, f"{label} already exists", "uniqueness")

    def create(self, data):
        vals = self._values(data)
        self._check_unique(vals)
        vals["endpoint_id"] = self.endpoint.id
        if self.endpoint.auto_map_groups:
            name = vals["display_name_scim"].strip().lower()
            matches = self.env["res.groups"].search([]).filtered(
                lambda g: g.full_name.lower() == name
            )
            matches -= self.endpoint._get_protected_groups()
            vals["odoo_group_ids"] = [Command.set(matches.ids)]
        return self.records.create(vals)

    def update(self, group, data):
        vals = self._values(data)
        self._check_unique(vals, group.id)
        group.write(vals)

    def delete(self, group):
        group.unlink()


RESOURCES = {"Users": ScimUsers, "Groups": ScimGroups}


class ScimController(http.Controller):
    def _run(self, handler):
        """Authenticate, run in a savepoint, translate errors to SCIM."""
        header = request.httprequest.headers.get("Authorization", "")
        scheme, _sep, token = header.partition(" ")
        endpoint = request.env["scim.endpoint"]._from_token(
            token.strip() if scheme.lower() == "bearer" else ""
        )
        if not endpoint:
            return _error(401, "Invalid token")
        context = {"allowed_company_ids": endpoint.company_id.ids, "lang": "en_US"}
        env = request.env(user=SUPERUSER_ID, context=context)
        try:
            with env.cr.savepoint():
                return handler(env, endpoint.with_env(env))
        except ScimError as e:
            return _error(e.status, e.detail, e.scim_type)
        except psycopg2.IntegrityError:
            return _error(409, "Unique value already in use", "uniqueness")
        except (ValidationError, UserError, AccessError, RedirectWarning) as e:
            return _error(400, str(e.args[0]), "invalidValue")
        except (AttributeError, TypeError, KeyError):
            _logger.warning("SCIM: malformed request", exc_info=True)
            return _error(400, "Malformed request", "invalidSyntax")

    @http.route(
        [f"{BASE}/<any(Users,Groups):kind>"], methods=["GET", "POST"], **ROUTE
    )
    def collection(self, kind, **params):
        def handler(env, endpoint):
            resource = RESOURCES[kind](env, endpoint)
            if request.httprequest.method == "POST":
                record = resource.create(_body())
                data = resource.dump(record)
                return _response(data, 201, [("Location", data["meta"]["location"])])
            args = request.httprequest.args
            try:
                start = max(int(args.get("startIndex", 1)), 1)
                count = min(max(int(args.get("count", 100)), 0), MAX_RESULTS)
            except ValueError:
                raise ScimError(400, "Invalid paging", "invalidValue") from None
            domain = resource.scope() & _domain(args.get("filter"), resource.mapping)
            total = resource.records.search_count(domain)
            records = resource.records.search(
                domain, offset=start - 1, limit=count, order="id"
            ) if count else []
            items = [self._trim(resource.dump(r)) for r in records]
            return _response(
                {
                    "schemas": [LIST_SCHEMA],
                    "totalResults": total,
                    "startIndex": start,
                    "itemsPerPage": len(items),
                    "Resources": items,
                }
            )

        return self._run(handler)

    @http.route(
        [f"{BASE}/<any(Users,Groups):kind>/<string:res_id>"],
        methods=["GET", "PUT", "PATCH", "DELETE"],
        **ROUTE,
    )
    def item(self, kind, res_id, **params):
        def handler(env, endpoint):
            resource = RESOURCES[kind](env, endpoint)
            record = resource.records.browse()
            if res_id.isdigit():
                record = resource.records.search(
                    resource.scope() & Domain("id", "=", int(res_id))
                )
            if not record:
                raise ScimError(404, "Resource not found")
            method = request.httprequest.method
            if method == "DELETE":
                resource.delete(record)
                return _response(None, 204)
            if method == "PUT":
                resource.update(record, _body())
            elif method == "PATCH":
                operations = _get(_body(), "Operations")
                resource.update(record, apply_patch(resource.dump(record), operations))
            return _response(self._trim(resource.dump(record)))

        return self._run(handler)

    def _trim(self, data):
        excluded = request.httprequest.args.get("excludedAttributes", "")
        for name in excluded.split(","):
            if name.strip() not in ("", "id", "schemas"):
                data.pop(name.strip(), None)
        return data

    # ---------------------------------------------------------------- discovery
    @http.route(f"{BASE}/ServiceProviderConfig", methods=["GET"], **ROUTE)
    def service_provider_config(self, **params):
        off = {"supported": False}
        return self._run(
            lambda env, ep: _response(
                {
                    "schemas": [
                        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
                    ],
                    "patch": {"supported": True},
                    "bulk": {**off, "maxOperations": 0, "maxPayloadSize": 0},
                    "filter": {"supported": True, "maxResults": MAX_RESULTS},
                    "changePassword": off,
                    "sort": off,
                    "etag": off,
                    "authenticationSchemes": [
                        {
                            "type": "oauthbearertoken",
                            "name": "Bearer Token",
                            "description": "Static token of the SCIM endpoint",
                        }
                    ],
                }
            )
        )

    def _discovery(self, items, item_id):
        def handler(env, endpoint):
            if item_id:
                found = next((i for i in items if i["id"] == item_id), None)
                if not found:
                    raise ScimError(404, "Resource not found")
                return _response(found)
            return _response(
                {
                    "schemas": [LIST_SCHEMA],
                    "totalResults": len(items),
                    "startIndex": 1,
                    "itemsPerPage": len(items),
                    "Resources": items,
                }
            )

        return self._run(handler)

    @http.route(
        [f"{BASE}/ResourceTypes", f"{BASE}/ResourceTypes/<string:item_id>"],
        methods=["GET"],
        **ROUTE,
    )
    def resource_types(self, item_id=None, **params):
        items = [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": name,
                "name": name,
                "endpoint": f"/{name}s",
                "schema": schema,
            }
            for name, schema in (("User", USER_SCHEMA), ("Group", GROUP_SCHEMA))
        ]
        return self._discovery(items, item_id)

    @http.route(
        [f"{BASE}/Schemas", f"{BASE}/Schemas/<string:item_id>"],
        methods=["GET"],
        **ROUTE,
    )
    def schemas(self, item_id=None, **params):
        def attr(name, kind="string", multi=False, required=False, **extra):
            return {
                "name": name,
                "type": kind,
                "multiValued": multi,
                "required": required,
                "mutability": "readWrite",
                "returned": "default",
                **extra,
            }

        def complex_(name, subs, multi=True):
            return attr(name, "complex", multi, subAttributes=[attr(s) for s in subs])

        user = [
            attr("userName", required=True, uniqueness="server"),
            complex_("name", ["formatted", "givenName", "familyName"], False),
            attr("displayName"),
            attr("title"),
            attr("preferredLanguage"),
            attr("active", "boolean"),
            complex_("emails", ["value", "type"]),
            complex_("phoneNumbers", ["value", "type"]),
        ]
        group = [attr("displayName", required=True), complex_("members", ["value"])]
        items = [
            {"id": USER_SCHEMA, "name": "User", "attributes": user},
            {"id": GROUP_SCHEMA, "name": "Group", "attributes": group},
        ]
        return self._discovery(items, item_id)
