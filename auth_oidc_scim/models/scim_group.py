from odoo import api, fields, models


class ScimGroup(models.Model):
    _name = "scim.group"
    _description = "SCIM Group"
    _rec_name = "display_name_scim"
    _order = "display_name_scim, id"

    endpoint_id = fields.Many2one(
        "scim.endpoint", required=True, ondelete="cascade", index=True
    )
    display_name_scim = fields.Char(string="Name", required=True)
    external_id = fields.Char(string="External ID", index=True)
    user_ids = fields.Many2many(
        "res.users",
        "scim_group_res_users_rel",
        "scim_group_id",
        "user_id",
        string="Members",
        context={"active_test": False},
    )
    odoo_group_ids = fields.Many2many("res.groups", string="Grants Odoo groups")

    _external_id_uniq = models.Constraint(
        "unique(endpoint_id, external_id)",
        "A SCIM group with this externalId already exists.",
    )

    def _members(self):
        return self.sudo().with_context(active_test=False).user_ids

    @api.model_create_multi
    def create(self, vals_list):
        groups = super().create(vals_list)
        groups._members()._scim_sync_groups()
        return groups

    def write(self, vals):
        before = self._members()
        res = super().write(vals)
        after = self._members()
        if "odoo_group_ids" in vals:
            (before | after)._scim_sync_groups()
        elif "user_ids" in vals:
            # only changed members, clients give up after a few seconds
            ((before - after) | (after - before))._scim_sync_groups()
        return res

    def unlink(self):
        members = self._members()
        res = super().unlink()
        members._scim_sync_groups()
        return res
