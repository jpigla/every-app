"""Install ARD's provider-specific policy using the pinned authentik container."""
from authentik.core.models import Application, Group
from authentik.flows.models import Flow, FlowStageBinding
from authentik.policies.models import PolicyBinding
from authentik.providers.oauth2.models import ScopeMapping
from authentik.stages.authenticator_validate.models import AuthenticatorValidateStage
from django.db import transaction

with transaction.atomic():
    app = Application.objects.get(slug="ard-toolbox")
    provider = app.provider.oauth2provider
    assert provider.client_id == "ard-toolbox" and provider.grant_types == ["authorization_code"]
    group, _ = Group.objects.get_or_create(name="ARD Toolbox Access")
    assert not group.is_superuser
    # A missing or malformed administrative record fails closed.
    mapping, _ = ScopeMapping.objects.update_or_create(
        name="ARD Toolbox independently verified email",
        defaults={
            "scope_name": "email",
            "description": "Email address verified by a Toolbox administrator",
            "expression": """
group = request.user.groups.filter(name="ARD Toolbox Access").first()
addresses = group.attributes.get("ard_verified_emails", {}) if group else {}
email = request.user.email
verified = isinstance(addresses, dict) and bool(email) and addresses.get(str(request.user.uuid)) == email
return {"email": email, "email_verified": verified}
""".strip(),
        },
    )
    flow, _ = Flow.objects.update_or_create(
        slug="ard-toolbox-authorization-mfa",
        defaults={"name": "ARD Toolbox Authorization", "title": "ARD SEO-Toolbox MFA",
                  "designation": "authorization", "authentication": "require_authenticated"},
    )
    totp, _ = AuthenticatorValidateStage.objects.update_or_create(
        name="ard-toolbox-require-totp",
        defaults={"device_classes": ["totp"], "not_configured_action": "deny",
                  "last_auth_threshold": "seconds=0"},
    )
    FlowStageBinding.objects.update_or_create(target=flow, stage=totp, defaults={"order": 10})
    PolicyBinding.objects.update_or_create(
        target=app, group=group, defaults={"order": 10, "enabled": True, "negate": False, "dry_run": False},
    )
    # Do not silently leave any old OR-binding that would admit other users.
    assert not PolicyBinding.objects.filter(target=app, enabled=True).exclude(group=group).exists()
    provider.property_mappings.remove(*provider.property_mappings.filter(scopemapping__scope_name="email"))
    provider.property_mappings.add(mapping)
    provider.authorization_flow = flow
    provider.include_claims_in_id_token = True
    provider.save(update_fields=("authorization_flow", "include_claims_in_id_token"))

print("ARD_POLICY_OK")
