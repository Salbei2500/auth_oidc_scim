"""Contract of SAM (simonknittel/sam, docs/architecture/scim.md): only GET, POST
and PUT, no filter, paged reads, reconciliation by externalId."""

from odoo.tests import tagged

from .test_scim import ScimCase

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"


@tagged("post_install", "-at_install")
class TestSamContract(ScimCase):
    def read_all(self, kind, page=2):
        items, start = [], 1
        while True:
            status, data = self.call("GET", f"/{kind}?startIndex={start}&count={page}")
            self.assertEqual(status, 200, data)
            items += data["Resources"]
            start += len(data["Resources"])
            if not data["Resources"] or start > data["totalResults"]:
                return {i["externalId"]: i for i in items if i.get("externalId")}

    def person(self, sam_id, mail, handle, active=True):
        return {
            "schemas": [USER],
            "externalId": sam_id,
            "userName": mail,
            "emails": [{"value": mail, "primary": True}],
            "displayName": handle,
            "active": active,
        }

    def assert_in_sync(self, wanted, got):
        """Otherwise SAM would send the same difference forever."""
        for key in ("externalId", "userName", "displayName", "active"):
            self.assertEqual(got[key], wanted[key], key)
        self.assertEqual(got["emails"][0]["value"], wanted["emails"][0]["value"])

    def test_users(self):
        wanted = [self.person(f"id{i}", f"P{i}@Example.com", f"Handle_{i}") for i in range(5)]
        wanted[4]["active"] = False
        for body in wanted:
            status, data = self.call("POST", "/Users", body)
            self.assertEqual(status, 201, data)
        got = self.read_all("Users")
        self.assertEqual(len(got), 5, "inactive users must be listed")
        for body in wanted:
            self.assert_in_sync(body, got[body["externalId"]])
        changed = self.person("id0", "new@example.com", "NewHandle")
        status, data = self.call("PUT", f"/Users/{got['id0']['id']}", changed)
        self.assertEqual(status, 200, data)
        self.assert_in_sync(changed, self.read_all("Users")["id0"])
        login = self.env["res.users"]._auth_oauth_signin(
            self.provider.id, {"user_id": "id0"}, {"access_token": "t"}
        )
        self.assertEqual(login, "new@example.com", "sub == externalId")

    def test_inactive_ends_sessions(self):
        body = self.person("id1", "p1@example.com", "One")
        user = self.user(self.call("POST", "/Users", body)[1])
        user.password = "p1-password-123"
        self.authenticate(user.login, "p1-password-123")
        profile = self.url_open("/web/session/get_session_info", json={}).json()
        self.assertEqual(profile["result"]["uid"], user.id)
        sid = self.session.sid
        for active in (False, True):
            body["active"] = active
            self.assertEqual(self.call("PUT", f"/Users/{user.id}", body)[0], 200)
            self.opener.cookies.set("session_id", sid)
            answer = self.url_open("/web/session/get_session_info", json={}).json()
            self.assertFalse(answer.get("result", {}).get("uid"), f"session alive, active={active}")

    def test_manual_admin_can_still_be_revoked(self):
        body = self.person("id1", "p1@example.com", "One")
        user = self.user(self.call("POST", "/Users", body)[1])
        user.group_ids = [(4, self.env.ref("base.group_system").id)]
        renamed = dict(body, displayName="Changed")
        self.assertEqual(self.call("PUT", f"/Users/{user.id}", renamed)[0], 403)
        body["active"] = False
        self.assertEqual(self.call("PUT", f"/Users/{user.id}", body)[0], 200)
        self.assertFalse(user.active)

    def test_groups(self):
        ids = [
            self.call("POST", "/Users", self.person(f"id{i}", f"p{i}@example.com", f"H{i}"))[1]["id"]
            for i in range(3)
        ]

        def role(external_id, name, members):
            return {
                "schemas": [GROUP],
                "externalId": external_id,
                "displayName": name,
                "members": [{"value": m} for m in members],
            }

        for body in (role("r1", "Pilot", ids), role("r2", "Miner", []), role("r3", "Medic", [])):
            status, data = self.call("POST", "/Groups", body)
            self.assertEqual(status, 201, data)
        self.assertEqual(self.call("POST", "/Groups", role("r1", "Other", []))[0], 409)
        got = self.read_all("Groups")
        self.assertEqual({m["value"] for m in got["r1"]["members"]}, set(ids))
        record = self.env["scim.group"].browse(int(got["r1"]["id"]))
        manager = self.env.ref("base.group_partner_manager")
        record.odoo_group_ids = manager
        # two roles swap their names, the mapping stays with the externalId
        for key, name in (("r1", "Miner"), ("r2", "Pilot")):
            members = ids if key == "r1" else []
            status, data = self.call("PUT", f"/Groups/{got[key]['id']}", role(key, name, members))
            self.assertEqual(status, 200, data)
        self.assertEqual(record.odoo_group_ids, manager)
        users = self.env["res.users"].browse([int(i) for i in ids])
        self.assertTrue(all(manager in u.group_ids for u in users))
        # role no longer selected: empty member list
        self.call("PUT", f"/Groups/{got['r1']['id']}", role("r1", "Miner", []))
        self.assertFalse(any(manager in u.group_ids for u in users))
        self.assertEqual(self.read_all("Groups")["r1"]["members"], [])
