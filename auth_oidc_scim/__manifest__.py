# License: AGPL-3.0 or later (http://www.gnu.org/licenses/agpl)
{
    "name": "SCIM 2.0 Provisioning for OpenID Connect",
    "version": "19.0.1.1.0",
    "license": "AGPL-3",
    "author": "Custom",
    "category": "Tools",
    "summary": "Provision users, groups and access rights from your OIDC IdP",
    "description": "SCIM 2.0 server for Odoo, linked to OpenID Connect logins. "
    "See README.md.",
    "depends": ["auth_oidc"],
    "data": [
        "security/ir.model.access.csv",
        "views/scim_views.xml",
    ],
    "installable": True,
}
