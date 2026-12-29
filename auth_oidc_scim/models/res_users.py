import logging
from collections import defaultdict

from odoo import Command, fields, models

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    _inherit = "res.users"

    scim_endpoint_id = fields.Many2one(
        "scim.endpoint", copy=False, index=True, groups="base.group_system"
    )
    scim_external_id = fields.Char(copy=False, groups="base.group_system")
    scim_given_name = fields.Char(copy=False, groups="base.group_system")
    scim_family_name = fields.Char(copy=False, groups="base.group_system")
    # part of the session token: raising it ends all sessions for good, even
    # after the account is reactivated. NULL (never revoked) changes no token.
    scim_session_epoch = fields.Integer(copy=False, groups="base.group_system")
    scim_deleted = fields.Boolean(copy=False, groups="base.group_system")
    scim_group_ids = fields.Many2many(
        "scim.group",
        "scim_group_res_users_rel",
        "user_id",
        "scim_group_id",
        string="SCIM Groups",
        copy=False,
        groups="base.group_system",
    )
    scim_granted_group_ids = fields.Many2many(
        "res.groups",
        "scim_granted_res_groups_rel",
        "user_id",
        "group_id",
        string="Groups granted by SCIM",
        copy=False,
        groups="base.group_system",
    )

    def _get_session_token_fields(self):
        return super()._get_session_token_fields() | {"scim_session_epoch"}

    def _scim_is_builtin(self):
        self.ensure_one()
        user_admin = self.env.ref("base.user_admin", raise_if_not_found=False)
        public = self.env.ref("base.public_user")
        return self.id == 1 or self == user_admin or self == public

    def _scim_is_protected(self, endpoint):
        """Accounts the endpoint must not modify (deactivation excepted)."""
        if self._scim_is_builtin():
            return True
        admin = self.env.ref("base.group_system") | self.env.ref("base.group_erp_manager")
        return not endpoint.allow_admin_groups and bool(self.sudo().all_group_ids & admin)

    def _scim_sync_groups(self):
        """Apply the group mapping. Only groups previously granted by SCIM are
        ever removed, manually assigned groups stay untouched."""
        internal = self.env.ref("base.group_user")
        portal = self.env.ref("base.group_portal")
        public = self.env.ref("base.group_public")
        # users with the same result are written together, which is much faster
        batches = defaultdict(list)
        protected = {}
        for user in self.sudo().with_context(active_test=False):
            endpoint = user.scim_endpoint_id
            if not endpoint:
                continue
            desired = user.scim_group_ids.odoo_group_ids.filtered(
                lambda g: not g.all_implied_ids & (portal | public)
            )
            if not endpoint.allow_admin_groups:
                if endpoint not in protected:
                    protected[endpoint] = endpoint._get_protected_groups()
                blocked = desired & protected[endpoint]
                if blocked:
                    _logger.warning(
                        "SCIM: administrator groups %s not granted to %s",
                        blocked.mapped("full_name"),
                        user.login,
                    )
                desired -= blocked
            granted = user.scim_granted_group_ids
            add = desired - user.group_ids
            remove = granted - desired
            final = (user.group_ids - remove) | add
            # internal and portal are mutually exclusive
            if internal in desired.all_implied_ids:
                final -= portal
            if not final.all_implied_ids & (internal | portal | public):
                final |= portal if endpoint.default_user_type == "portal" else internal
            new_granted = (granted & desired) | add
            if final == user.group_ids and new_granted == granted:
                continue
            key = (tuple(sorted(final.ids)), tuple(sorted(new_granted.ids)))
            batches[key].append(user.id)
        for (group_ids, granted_ids), user_ids in batches.items():
            self.sudo().browse(user_ids).write(
                {
                    "group_ids": [Command.set(group_ids)],
                    "scim_granted_group_ids": [Command.set(granted_ids)],
                }
            )
