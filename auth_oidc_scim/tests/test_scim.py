import json

from odoo.tests import HttpCase, tagged


class ScimCase(HttpCase):
    def setUp(self):
        super().setUp()
        self.provider = self.env["auth.oauth.provider"].create(
            {
                "name": "Test IdP",
                "body": "Login",
                "client_id": "odoo",
                "auth_endpoint": "https://idp.example.com/auth",
                "token_endpoint": "https://idp.example.com/token",
                "jwks_uri": "https://idp.example.com/jwks",
                "flow": "id_token_code",
                "enabled": True,
            }
        )
        self.endpoint = self.env["scim.endpoint"].create(
            {"name": "Test", "provider_id": self.provider.id}
        )
        self.token = self.endpoint._new_token()

    def call(self, method, path, data=None, token=None):
        response = self.opener.request(
            method,
            self.base_url() + "/scim/v2" + path,
            data=None if data is None else json.dumps(data),
            headers={
                "Authorization": f"Bearer {token or self.token}",
                "Content-Type": "application/scim+json",
            },
            timeout=30,
        )
        self.env.invalidate_all()
        return response.status_code, response.json() if response.content else None

    def patch(self, path, *operations):
        return self.call("PATCH", path, {"Operations": list(operations)})

    def new_user(self, login="jane@example.com", sub="sub-1"):
        return self.call(
            "POST",
            "/Users",
            {
                "userName": login,
                "externalId": sub,
                "name": {"givenName": "Jane", "familyName": "Doe"},
                "active": True,
            },
        )

    def user(self, data):
        return self.env["res.users"].with_context(active_test=False).browse(int(data["id"]))


@tagged("post_install", "-at_install")
class TestScim(ScimCase):
    def test_auth_and_discovery(self):
        self.assertEqual(self.call("GET", "/Users", token="wrong")[0], 401)
        for path in ("/ServiceProviderConfig", "/ResourceTypes", "/Schemas"):
            self.assertEqual(self.call("GET", path)[0], 200, path)
        self.endpoint.active = False
        self.assertEqual(self.call("GET", "/Users")[0], 401)

    def test_user_lifecycle_and_oidc_link(self):
        status, data = self.new_user()
        self.assertEqual(status, 201, data)
        user = self.user(data)
        self.assertEqual(user.name, "Jane Doe")
        self.assertEqual(user.oauth_uid, "sub-1")
        self.assertTrue(user._is_internal())
        # the OIDC login finds exactly this account
        login = self.env["res.users"]._auth_oauth_signin(
            self.provider.id, {"user_id": "sub-1"}, {"access_token": "t"}
        )
        self.assertEqual(login, "jane@example.com")
        self.assertEqual(self.new_user()[0], 409)
        _s, found = self.call("GET", '/Users?filter=userName eq "JANE@example.com"')
        self.assertEqual(found["totalResults"], 1)
        # Entra ID style patch
        status, data2 = self.patch(
            f"/Users/{user.id}",
            {"op": "Replace", "path": "name.familyName", "value": "Roe"},
            {"op": "Replace", "path": "active", "value": "False"},
            {"op": "Add", "path": 'phoneNumbers[type eq "work"].value', "value": "123"},
        )
        self.assertEqual(status, 200, data2)
        self.assertEqual((user.name, user.active, user.phone), ("Jane Roe", False, "123"))
        self.assertFalse(user.sudo().oauth_access_token)
        self.assertEqual(self.patch(f"/Users/{user.id}", {"op": "replace", "value": {"active": True}})[0], 200)
        self.assertTrue(user.active)
        self.assertEqual(self.call("DELETE", f"/Users/{user.id}")[0], 204)
        self.assertFalse(user.active)
        self.assertEqual(self.call("GET", f"/Users/{user.id}")[0], 404)
        status, again = self.new_user()
        self.assertEqual((status, again["id"]), (201, str(user.id)))

    def test_group_rights(self):
        manager = self.env.ref("base.group_partner_manager")
        manual = self.env.ref("base.group_multi_currency")
        user = self.user(self.new_user()[1])
        user.group_ids = [(4, manual.id)]
        status, data = self.call("POST", "/Groups", {"displayName": "crm"})
        self.assertEqual(status, 201, data)
        group = self.env["scim.group"].browse(int(data["id"]))
        group.odoo_group_ids = manager | manual
        status, data = self.patch(
            f"/Groups/{group.id}",
            {"op": "add", "path": "members", "value": [{"value": str(user.id)}]},
        )
        self.assertEqual(status, 200, data)
        self.assertIn(manager, user.group_ids)
        self.patch(f"/Groups/{group.id}", {"op": "remove", "path": f'members[value eq "{user.id}"]'})
        self.assertNotIn(manager, user.group_ids)
        self.assertIn(manual, user.group_ids, "manual rights must survive")
        group.user_ids = user
        self.assertEqual(self.call("DELETE", f"/Groups/{group.id}")[0], 204)
        self.assertNotIn(manager, user.group_ids)

    def test_portal_upgrade_and_back(self):
        self.endpoint.default_user_type = "portal"
        user = self.user(self.new_user()[1])
        self.assertTrue(user._is_portal())
        staff = self.env["res.groups"].create(
            {"name": "Staff", "implied_ids": [(4, self.env.ref("base.group_user").id)]}
        )
        group = self.env["scim.group"].create(
            {
                "endpoint_id": self.endpoint.id,
                "display_name_scim": "staff",
                "odoo_group_ids": [(4, staff.id)],
                "user_ids": [(4, user.id)],
            }
        )
        self.assertTrue(user._is_internal())
        group.unlink()
        self.assertTrue(user._is_portal())

    def test_admin_protection(self):
        system = self.env.ref("base.group_system")
        user = self.user(self.new_user()[1])
        self.env["scim.group"].create(
            {
                "endpoint_id": self.endpoint.id,
                "display_name_scim": "admins",
                "odoo_group_ids": [(4, system.id)],
                "user_ids": [(4, user.id)],
            }
        )
        self.assertNotIn(system, user.all_group_ids)
        self.endpoint.allow_admin_groups = True
        self.assertIn(system, user.all_group_ids)
        self.endpoint.allow_admin_groups = False
        self.assertNotIn(system, user.all_group_ids)
        # never take over the built-in administrator
        self.endpoint.link_existing_users = True
        admin = self.env.ref("base.user_admin")
        self.assertEqual(self.new_user(admin.login, "evil")[0], 403)
        self.assertNotEqual(admin.oauth_uid, "evil")

    def test_errors_and_isolation(self):
        user = self.user(self.new_user()[1])
        self.assertEqual(self.new_user("other@example.com", "sub-1")[0], 409)
        self.assertEqual(self.call("GET", '/Users?filter=foo eq "1"')[0], 400)
        self.assertEqual(self.call("POST", "/Users", {"externalId": "x"})[0], 400)
        status, _d = self.call(
            "POST", "/Groups", {"displayName": "g", "members": [{"value": "1"}]}
        )
        self.assertEqual(status, 400, "unmanaged users cannot become members")
        other = self.env["scim.endpoint"].create(
            {"name": "Other", "provider_id": self.provider.id}
        )
        token = other._new_token()
        self.assertEqual(self.call("GET", f"/Users/{user.id}", token=token)[0], 404)
