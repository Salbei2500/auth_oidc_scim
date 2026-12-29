import hashlib
import secrets

from odoo import api, fields, models


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class ScimEndpoint(models.Model):
    _name = "scim.endpoint"
    _description = "SCIM Endpoint"

    name = fields.Char(required=True)
    active = fields.Boolean(default=True)
    provider_id = fields.Many2one(
        "auth.oauth.provider",
        string="OpenID Connect Provider",
        required=True,
        ondelete="restrict",
        domain=[("flow", "in", ("id_token", "id_token_code"))],
    )
    company_id = fields.Many2one(
        "res.company", required=True, default=lambda self: self.env.company
    )
    oauth_uid_source = fields.Selection(
        [
            ("externalId", "externalId"),
            ("userName", "userName"),
            ("email", "Primary email"),
        ],
        string="OIDC subject is taken from",
        required=True,
        default="externalId",
        help="SCIM attribute that equals the OIDC 'sub' claim (or the claim "
        "mapped to user_id in the provider's token map).",
    )
    default_user_type = fields.Selection(
        [("internal", "Internal User"), ("portal", "Portal User")],
        required=True,
        default="internal",
    )
    link_existing_users = fields.Boolean(
        help="If the IdP creates a user whose login already exists in Odoo, take "
        "over that account instead of answering with a conflict.",
    )
    auto_map_groups = fields.Boolean(
        string="Map groups by name",
        help="A new SCIM group named exactly like an Odoo group "
        "(e.g. 'Sales / Administrator') is mapped automatically.",
    )
    allow_admin_groups = fields.Boolean(
        string="Allow administrator rights",
        help="Allow SCIM to grant Settings / Access Rights and to modify "
        "administrator accounts. Anyone controlling the IdP then controls Odoo.",
    )
    token_hash = fields.Char(readonly=True, copy=False, index=True)
    base_url = fields.Char(string="SCIM Base URL", compute="_compute_base_url")

    def _compute_base_url(self):
        url = self.env["ir.config_parameter"].sudo().get_param("web.base.url", "")
        for endpoint in self:
            endpoint.base_url = url.rstrip("/") + "/scim/v2"

    def _new_token(self):
        self.ensure_one()
        token = secrets.token_urlsafe(32)
        self.token_hash = _hash(token)
        return token

    def action_generate_token(self):
        wizard = self.env["scim.token.wizard"].create({"token": self._new_token()})
        return {
            "type": "ir.actions.act_window",
            "res_model": wizard._name,
            "res_id": wizard.id,
            "view_mode": "form",
            "target": "new",
        }

    @api.model
    def _from_token(self, token):
        if not token:
            return self.browse()
        return self.sudo().search([("token_hash", "=", _hash(token))], limit=1)

    def _get_protected_groups(self):
        admin = self.env.ref("base.group_system") | self.env.ref("base.group_erp_manager")
        groups = self.env["res.groups"].sudo().search([])
        return groups.filtered(lambda g: g.all_implied_ids & admin)

    def action_resync(self):
        for endpoint in self:
            self.env["res.users"].sudo().with_context(active_test=False).search(
                [("scim_endpoint_id", "=", endpoint.id)]
            )._scim_sync_groups()

    def write(self, vals):
        res = super().write(vals)
        if "allow_admin_groups" in vals:
            self.action_resync()
        return res


class ScimTokenWizard(models.TransientModel):
    _name = "scim.token.wizard"
    _description = "SCIM Token"

    token = fields.Char(readonly=True)
