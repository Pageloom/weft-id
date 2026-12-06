#!/usr/bin/env python3
"""Meridian Health dev seed script.

Provisions a complete Meridian Health tenant with realistic data for
development and testing: 350 users, 32 groups, 9 IdP assertion groups,
5 service providers, 3 IdPs, plus the OIDC apps, client registration and
outbound SCIM state the docs screenshots show (dev/screenshots.toml).

Usage:
    python ./dev/seed_dev.py

Idempotent: safe to re-run. Skips resources that already exist.
"""

import hashlib
import logging
import random
import secrets
import sys
from datetime import UTC, datetime, timedelta

import database
import oauth2
import utils.password
import utils.saml
from dev.tenants import provision_tenant
from services.groups.idp import create_idp_base_group, get_or_create_idp_group
from settings import IS_DEV
from utils.scim_crypto import encrypt_token

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEV_PASSWORD = "devpass123"
SUBDOMAIN = "meridian-health"
TENANT_NAME = "Meridian Health"
EMAIL_DOMAIN = "meridian-health.dev"
BASE_URL = f"https://{SUBDOMAIN}.weftid.localhost"

ATTRIBUTE_MAPPING = {
    "email": "email",
    "first_name": "firstName",
    "last_name": "lastName",
}

FIRST_NAMES = [
    "James",
    "Mary",
    "John",
    "Patricia",
    "Robert",
    "Jennifer",
    "Michael",
    "Linda",
    "William",
    "Barbara",
    "David",
    "Elizabeth",
    "Richard",
    "Susan",
    "Joseph",
    "Jessica",
    "Thomas",
    "Sarah",
    "Charles",
    "Karen",
    "Christopher",
    "Nancy",
    "Daniel",
    "Lisa",
    "Matthew",
    "Betty",
    "Anthony",
    "Margaret",
    "Mark",
    "Sandra",
    "Donald",
    "Ashley",
    "Steven",
    "Kimberly",
    "Paul",
    "Emily",
    "Andrew",
    "Donna",
    "Joshua",
    "Michelle",
    "Kenneth",
    "Dorothy",
    "Kevin",
    "Carol",
    "Brian",
    "Amanda",
    "George",
    "Melissa",
    "Edward",
    "Deborah",
    "Ronald",
    "Stephanie",
    "Timothy",
    "Rebecca",
    "Jason",
    "Sharon",
    "Jeffrey",
    "Laura",
    "Ryan",
    "Cynthia",
    "Jacob",
    "Kathleen",
    "Gary",
    "Amy",
]

LAST_NAMES = [
    "Smith",
    "Johnson",
    "Williams",
    "Brown",
    "Jones",
    "Garcia",
    "Miller",
    "Davis",
    "Rodriguez",
    "Martinez",
    "Hernandez",
    "Lopez",
    "Gonzalez",
    "Wilson",
    "Anderson",
    "Thomas",
    "Taylor",
    "Moore",
    "Jackson",
    "Martin",
    "Lee",
    "Perez",
    "Thompson",
    "White",
    "Harris",
    "Sanchez",
    "Clark",
    "Ramirez",
    "Lewis",
    "Robinson",
    "Walker",
    "Young",
    "Allen",
    "King",
    "Wright",
    "Scott",
    "Torres",
    "Nguyen",
    "Hill",
    "Flores",
    "Green",
    "Adams",
    "Nelson",
    "Baker",
    "Hall",
    "Rivera",
    "Campbell",
    "Mitchell",
    "Carter",
    "Roberts",
    "Gomez",
    "Phillips",
    "Evans",
    "Turner",
    "Diaz",
    "Parker",
    "Cruz",
    "Edwards",
    "Collins",
    "Reyes",
    "Stewart",
    "Morris",
    "Morales",
    "Murphy",
]

# Named admin users: (first, last, email, role, dept_key)
ADMIN_USERS = [
    ("Admin", "User", f"admin@{EMAIL_DOMAIN}", "super_admin", "All Staff"),
    ("Clinical", "Admin", f"admin.clinical@{EMAIL_DOMAIN}", "admin", "Clinical Operations"),
    ("Research", "Admin", f"admin.research@{EMAIL_DOMAIN}", "admin", "Research & Innovation"),
    ("IT", "Admin", f"admin.it@{EMAIL_DOMAIN}", "admin", "Information Technology"),
    ("Compliance", "Admin", f"admin.compliance@{EMAIL_DOMAIN}", "admin", "Compliance & Risk"),
    ("Finance", "Admin", f"admin.finance@{EMAIL_DOMAIN}", "admin", "Finance & Accounting"),
    ("HR", "Admin", f"admin.hr@{EMAIL_DOMAIN}", "admin", "Human Resources"),
    ("Executive", "Admin", f"admin.executive@{EMAIL_DOMAIN}", "admin", "Executive Leadership"),
    ("Patient", "Admin", f"admin.patient@{EMAIL_DOMAIN}", "admin", "Patient Services"),
]

# Bulk member distribution: (dept_key, count)
DEPT_BUCKETS = [
    ("Clinical Operations", 60),
    ("Research & Innovation", 45),
    ("Information Technology", 40),
    ("Compliance & Risk", 35),
    ("Finance & Accounting", 40),
    ("Human Resources", 35),
    ("Executive Leadership", 15),
    ("Patient Services", 70),
]

# Group definitions: (name, description)
GROUP_DEFS = [
    # Root
    ("All Staff", "All Meridian Health employees"),
    # Clinical Operations
    ("Clinical Operations", "Clinical care delivery and patient-facing medical operations"),
    ("Emergency Department", "Emergency and acute care services"),
    ("Inpatient Care", "Hospitalized patient care and ward management"),
    ("Outpatient Services", "Scheduled outpatient appointments and procedures"),
    ("Intensive Care Unit", "Critical care and intensive monitoring"),
    # Research & Innovation
    ("Research & Innovation", "Clinical research, innovation, and data science"),
    ("Clinical Trials", "Regulatory-compliant clinical trial coordination"),
    ("Biostatistics & Analytics", "Statistical analysis and outcomes research"),
    ("Medical Informatics", "Healthcare data systems and clinical decision support"),
    # Information Technology
    ("Information Technology", "IT infrastructure, applications, and security"),
    ("Infrastructure & Cloud", "Servers, networking, and cloud platform management"),
    ("Application Support", "Clinical and business application support"),
    ("Cybersecurity", "Security operations, compliance, and incident response"),
    # Compliance & Risk
    ("Compliance & Risk", "Regulatory compliance and enterprise risk management"),
    ("HIPAA & Privacy", "HIPAA compliance, privacy officer functions, and PHI governance"),
    ("Risk Management", "Enterprise risk assessment and mitigation"),
    # Finance & Accounting
    ("Finance & Accounting", "Financial reporting, budgeting, and accounting"),
    ("General Accounting", "Accounts payable, receivable, and general ledger"),
    ("Budget & Planning", "Annual budgeting, forecasting, and financial planning"),
    # Human Resources
    ("Human Resources", "Talent management, benefits, and workforce strategy"),
    ("Talent Acquisition", "Recruiting, onboarding, and workforce planning"),
    ("Benefits & Compensation", "Employee benefits, payroll, and compensation programs"),
    # Executive Leadership
    ("Executive Leadership", "Senior executive leadership team"),
    ("C-Suite", "Chief executive officers and direct reports"),
    ("Board of Directors", "Governing board members and advisors"),
    # Patient Services
    ("Patient Services", "Patient experience, advocacy, and records management"),
    ("Patient Experience", "Patient satisfaction, care coordination, and advocacy"),
    ("Medical Records", "Health information management and records compliance"),
    # Cross-cutting
    (
        "Clinical Research Coordinators",
        "Staff who run clinical trials across both clinical operations and research",
    ),
    ("Leadership", "Cross-functional leadership and management team"),
    ("Remote Workers", "Employees working remotely or in hybrid arrangements"),
]

# Parent → child hierarchy edges
HIERARCHY = [
    # All Staff → each dept
    ("All Staff", "Clinical Operations"),
    ("All Staff", "Research & Innovation"),
    ("All Staff", "Information Technology"),
    ("All Staff", "Compliance & Risk"),
    ("All Staff", "Finance & Accounting"),
    ("All Staff", "Human Resources"),
    ("All Staff", "Executive Leadership"),
    ("All Staff", "Patient Services"),
    # Clinical Operations sub-depts
    ("Clinical Operations", "Emergency Department"),
    ("Clinical Operations", "Inpatient Care"),
    ("Clinical Operations", "Outpatient Services"),
    ("Clinical Operations", "Intensive Care Unit"),
    # Research & Innovation sub-depts
    ("Research & Innovation", "Clinical Trials"),
    ("Research & Innovation", "Biostatistics & Analytics"),
    ("Research & Innovation", "Medical Informatics"),
    # Information Technology sub-depts
    ("Information Technology", "Infrastructure & Cloud"),
    ("Information Technology", "Application Support"),
    ("Information Technology", "Cybersecurity"),
    # Compliance & Risk sub-depts
    ("Compliance & Risk", "HIPAA & Privacy"),
    ("Compliance & Risk", "Risk Management"),
    # Finance & Accounting sub-depts
    ("Finance & Accounting", "General Accounting"),
    ("Finance & Accounting", "Budget & Planning"),
    # Human Resources sub-depts
    ("Human Resources", "Talent Acquisition"),
    ("Human Resources", "Benefits & Compensation"),
    # Executive Leadership sub-depts
    ("Executive Leadership", "C-Suite"),
    ("Executive Leadership", "Board of Directors"),
    # Patient Services sub-depts
    ("Patient Services", "Patient Experience"),
    ("Patient Services", "Medical Records"),
    # DAG cross-cutting edges
    ("Clinical Operations", "Clinical Research Coordinators"),
    ("Research & Innovation", "Clinical Research Coordinators"),
    ("Executive Leadership", "Leadership"),
]

# Leaf sub-groups per department (for bulk user distribution)
DEPT_TO_LEAF_GROUPS: dict[str, list[str]] = {
    "Clinical Operations": [
        "Emergency Department",
        "Inpatient Care",
        "Outpatient Services",
        "Intensive Care Unit",
    ],
    "Research & Innovation": [
        "Clinical Trials",
        "Biostatistics & Analytics",
        "Medical Informatics",
    ],
    "Information Technology": ["Infrastructure & Cloud", "Application Support", "Cybersecurity"],
    "Compliance & Risk": ["HIPAA & Privacy", "Risk Management"],
    "Finance & Accounting": ["General Accounting", "Budget & Planning"],
    "Human Resources": ["Talent Acquisition", "Benefits & Compensation"],
    "Executive Leadership": ["C-Suite", "Board of Directors"],
    "Patient Services": ["Patient Experience", "Medical Records"],
}

# Service provider definitions: (name, slug)
SPS = [
    ("Compass Patient Portal", "compass-portal"),
    ("NorthStar HR", "northstar-hr"),
    ("Apex Analytics", "apex-analytics"),
    ("MediFlow EHR", "mediflow"),
    ("AuditBridge Compliance", "auditbridge"),
]

# SP → group access control
SP_GROUP_MAP = {
    "Compass Patient Portal": "Patient Services",
    "NorthStar HR": "Human Resources",
    "Apex Analytics": "Research & Innovation",
    "MediFlow EHR": "Clinical Operations",
    "AuditBridge Compliance": "Compliance & Risk",
}

# Identity provider definitions: (name, slug, domain_to_bind or None)
# Docs screenshot fixtures (dev/screenshots.toml). The OAuth2 apps get fixed
# client ids so the manifest can open their authorize URLs directly.
DOCS_PORTAL_CLIENT_ID = "meridian-care-portal"
DOCS_DISPLAY_CLIENT_ID = "meridian-ward-display"
DOCS_PORTAL_HOST = "https://portal.meridian-health.dev"
# Shown as BCDF-GHJK, the example code the user guide uses.
DOCS_DEVICE_USER_CODE = "BCDFGHJK"
# Outbound SCIM is configured on this SP but left disabled, so the worker
# never pushes to the placeholder target and the seeded history stays put.
DOCS_SCIM_SP = "MediFlow EHR"
DOCS_SCIM_TARGET = "https://scim.mediflow.example/scim/v2"

IDPS = [
    ("Cloudbridge IdP", "cloudbridge-idp", "cloudbridge.example.com"),
    ("Vertex SSO", "vertex-sso", None),
    ("HealthConnect SSO", "healthconnect-sso", None),
]

# IdP assertion groups (discovered from SAML claims during authentication)
IDP_ASSERTION_GROUPS: dict[str, list[str]] = {
    "Cloudbridge IdP": [
        "CB-Engineering",
        "CB-DevOps",
        "CB-Security",
        "CB-Product",
    ],
    "Vertex SSO": [
        "VTX-Physicians",
        "VTX-Nurses",
        "VTX-Lab-Technicians",
    ],
    "HealthConnect SSO": [
        "HC-Admissions",
        "HC-Billing",
    ],
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_tenant_id(subdomain: str) -> str:
    tenant = database.fetchone(
        database.UNSCOPED,
        "select id from tenants where subdomain = :subdomain",
        {"subdomain": subdomain},
    )
    if not tenant:
        raise RuntimeError(f"Tenant '{subdomain}' not found")
    return str(tenant["id"])


def _get_existing_emails(tenant_id: str) -> set[str]:
    rows = database.fetchall(tenant_id, "select email from user_emails", {})
    return {row["email"] for row in rows}


def _lookup_user_by_email(tenant_id: str, email: str) -> str | None:
    row = database.fetchone(
        tenant_id,
        """
        select u.id from users u
        join user_emails ue on ue.user_id = u.id and ue.is_primary = true
        where ue.email = :email
        """,
        {"email": email},
    )
    return str(row["id"]) if row else None


# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------


def step_1_tenant(log: logging.Logger) -> str:
    """Provision the Meridian Health tenant."""
    log.info("--- Step 1: Tenant ---")
    provision_tenant(SUBDOMAIN, TENANT_NAME)
    tenant_id = _get_tenant_id(SUBDOMAIN)
    log.info("Tenant ready: %s (%s)", SUBDOMAIN, tenant_id)
    return tenant_id


def step_2_admin_users(
    log: logging.Logger,
    tenant_id: str,
    password_hash: str,
) -> tuple[str, dict[str, str]]:
    """Create named admin and super-admin users.

    Returns (super_admin_id, {dept_key: user_id}).
    """
    log.info("--- Step 2: Admin users ---")
    existing_emails = _get_existing_emails(tenant_id)
    admin_ids: dict[str, str] = {}
    super_admin_id: str | None = None

    for first_name, last_name, email, role, dept_key in ADMIN_USERS:
        if email in existing_emails:
            uid = _lookup_user_by_email(tenant_id, email)
            if uid:
                admin_ids[dept_key] = uid
                if role == "super_admin":
                    super_admin_id = uid
            log.info("Admin exists: %s", email)
            continue

        user = database.fetchone(
            tenant_id,
            """
            insert into users (tenant_id, first_name, last_name, role, password_hash)
            values (:tenant_id, :first_name, :last_name, :role, :password_hash)
            returning id
            """,
            {
                "tenant_id": tenant_id,
                "first_name": first_name,
                "last_name": last_name,
                "role": role,
                "password_hash": password_hash,
            },
        )
        if not user:
            raise RuntimeError(f"Failed to create admin user: {email}")
        uid = str(user["id"])

        database.execute(
            tenant_id,
            """
            insert into user_emails (tenant_id, user_id, email, is_primary, verified_at)
            values (:tenant_id, :user_id, :email, true, now())
            """,
            {"tenant_id": tenant_id, "user_id": uid, "email": email},
        )

        existing_emails.add(email)
        admin_ids[dept_key] = uid
        if role == "super_admin":
            super_admin_id = uid
        log.info("Created admin: %s (%s)", email, role)

    if not super_admin_id:
        raise RuntimeError("No super_admin found or created")
    return super_admin_id, admin_ids


def step_3_bulk_users(
    log: logging.Logger,
    tenant_id: str,
    password_hash: str,
    existing_emails: set[str],
) -> dict[str, list[str]]:
    """Create bulk member users distributed across departments.

    Returns {dept_key: [user_id, ...]} for newly created users.
    """
    log.info("--- Step 3: Bulk users ---")
    dept_user_ids: dict[str, list[str]] = {dept: [] for dept, _ in DEPT_BUCKETS}
    created = 0

    for dept_key, count in DEPT_BUCKETS:
        for _ in range(count):
            first_name = random.choice(FIRST_NAMES)
            last_name = random.choice(LAST_NAMES)

            uid: str | None = None
            for attempt in range(10):
                suffix = "" if attempt == 0 else str(attempt)
                email = f"{first_name.lower()}.{last_name.lower()}{suffix}@{EMAIL_DOMAIN}"
                if email not in existing_emails:
                    existing_emails.add(email)
                    try:
                        user = database.fetchone(
                            tenant_id,
                            """
                            insert into users
                                (tenant_id, first_name, last_name, role, password_hash)
                            values (:tenant_id, :first_name, :last_name, 'member', :password_hash)
                            returning id
                            """,
                            {
                                "tenant_id": tenant_id,
                                "first_name": first_name,
                                "last_name": last_name,
                                "password_hash": password_hash,
                            },
                        )
                        if not user:
                            break
                        uid = str(user["id"])
                        database.execute(
                            tenant_id,
                            """
                            insert into user_emails
                                (tenant_id, user_id, email, is_primary, verified_at)
                            values (:tenant_id, :user_id, :email, true, now())
                            """,
                            {"tenant_id": tenant_id, "user_id": uid, "email": email},
                        )
                        created += 1
                        if created % 50 == 0:
                            log.info("Progress: %d bulk users created", created)
                    except Exception as e:
                        log.error("Error creating user %s: %s", email, str(e))
                    break

            if uid:
                dept_user_ids[dept_key].append(uid)

    log.info("Bulk user creation complete: %d created", created)
    return dept_user_ids


def step_4_groups(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
) -> dict[str, str]:
    """Create all groups. Returns {name: group_id}."""
    log.info("--- Step 4: Groups ---")
    groups: dict[str, str] = {}

    for name, description in GROUP_DEFS:
        existing = database.groups.get_weftid_group_by_name(tenant_id, name)
        if existing:
            groups[name] = str(existing["id"])
            log.info("Group exists: %s", name)
            continue

        group = database.groups.create_group(
            tenant_id=tenant_id,
            tenant_id_value=tenant_id,
            name=name,
            description=description,
            group_type="weftid",
            created_by=super_admin_id,
        )
        if not group:
            raise RuntimeError(f"Failed to create group: {name}")
        groups[name] = str(group["id"])
        log.info("Created group: %s", name)

    log.info("Groups ready: %d", len(groups))
    return groups


def step_5_group_hierarchy(
    log: logging.Logger,
    tenant_id: str,
    groups: dict[str, str],
) -> None:
    """Add parent-child hierarchy edges (idempotent via on conflict do nothing)."""
    log.info("--- Step 5: Group relationships ---")
    added = 0

    for parent_name, child_name in HIERARCHY:
        result = database.groups.add_group_relationship(
            tenant_id=tenant_id,
            tenant_id_value=tenant_id,
            parent_group_id=groups[parent_name],
            child_group_id=groups[child_name],
        )
        if result:
            added += 1

    log.info("Group relationships configured (%d new edges)", added)


def step_6_group_memberships(
    log: logging.Logger,
    tenant_id: str,
    groups: dict[str, str],
    super_admin_id: str,
    admin_ids: dict[str, str],
    dept_user_ids: dict[str, list[str]],
) -> None:
    """Assign users to groups."""
    log.info("--- Step 6: Group memberships ---")

    # Super admin → All Staff
    database.groups.bulk_add_group_members(
        tenant_id, tenant_id, groups["All Staff"], [super_admin_id]
    )

    # Dept admins → their dept groups
    for dept_key, uid in admin_ids.items():
        if dept_key in groups:
            database.groups.bulk_add_group_members(tenant_id, tenant_id, groups[dept_key], [uid])

    # Relevant admins → cross-cutting groups
    for dept_key, group_name in [
        ("Clinical Operations", "Clinical Research Coordinators"),
        ("Research & Innovation", "Clinical Research Coordinators"),
        ("Executive Leadership", "Leadership"),
    ]:
        if dept_key in admin_ids and group_name in groups:
            database.groups.bulk_add_group_members(
                tenant_id, tenant_id, groups[group_name], [admin_ids[dept_key]]
            )

    # Bulk users → leaf sub-groups (distributed round-robin)
    for dept_key, user_ids in dept_user_ids.items():
        if not user_ids:
            continue
        leaf_names = DEPT_TO_LEAF_GROUPS.get(dept_key, [])
        if not leaf_names:
            database.groups.bulk_add_group_members(tenant_id, tenant_id, groups[dept_key], user_ids)
            continue

        # Collect per-leaf buckets then batch-insert
        n = len(leaf_names)
        leaf_buckets: dict[str, list[str]] = {name: [] for name in leaf_names}
        for i, uid in enumerate(user_ids):
            leaf_buckets[leaf_names[i % n]].append(uid)

        for leaf_name, leaf_uids in leaf_buckets.items():
            if leaf_uids:
                database.groups.bulk_add_group_members(
                    tenant_id, tenant_id, groups[leaf_name], leaf_uids
                )

    # Remote Workers: ~30 users sampled across departments
    remote_sample: list[str] = []
    for user_ids in dept_user_ids.values():
        remote_sample.extend(user_ids[:5])
    if remote_sample:
        database.groups.bulk_add_group_members(
            tenant_id, tenant_id, groups["Remote Workers"], remote_sample[:30]
        )

    log.info("Group memberships configured")


def step_7_service_providers(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
) -> dict[str, str]:
    """Create service providers with per-SP signing certificates.

    Returns {sp_name: sp_id}.
    """
    log.info("--- Step 7: Service providers ---")
    sp_ids: dict[str, str] = {}

    for sp_name, slug in SPS:
        entity_id = f"https://{slug}.weftid.localhost/saml/metadata"
        acs_url = f"https://{slug}.weftid.localhost/saml/acs"
        slo_url = f"https://{slug}.weftid.localhost/saml/slo"

        existing = database.fetchone(
            tenant_id,
            "select id from service_providers where name = :name limit 1",
            {"name": sp_name},
        )
        if existing:
            sp_id = str(existing["id"])
            sp_ids[sp_name] = sp_id
            log.info("SP exists: %s", sp_name)
        else:
            sp = database.service_providers.create_service_provider(
                tenant_id=tenant_id,
                tenant_id_value=tenant_id,
                name=sp_name,
                entity_id=entity_id,
                acs_url=acs_url,
                slo_url=slo_url,
                created_by=super_admin_id,
                trust_established=True,
            )
            if not sp:
                raise RuntimeError(f"Failed to create SP: {sp_name}")
            sp_id = str(sp["id"])
            sp_ids[sp_name] = sp_id
            log.info("Created SP: %s (id=%s)", sp_name, sp_id)

        # Per-SP signing certificate
        existing_cert = database.sp_signing_certificates.get_signing_certificate(tenant_id, sp_id)
        if not existing_cert:
            cert_pem, key_pem = utils.saml.generate_sp_certificate(tenant_id)
            encrypted_key = utils.saml.encrypt_private_key(key_pem)
            expires_at = utils.saml.get_certificate_expiry(cert_pem)
            database.sp_signing_certificates.create_signing_certificate(
                tenant_id=tenant_id,
                sp_id=sp_id,
                tenant_id_value=tenant_id,
                certificate_pem=cert_pem,
                private_key_pem_enc=encrypted_key,
                expires_at=expires_at,
                created_by=super_admin_id,
            )
            log.info("Created signing cert for: %s", sp_name)
        else:
            log.info("Signing cert exists for: %s", sp_name)

    return sp_ids


def step_8_sp_group_assignments(
    log: logging.Logger,
    tenant_id: str,
    sp_ids: dict[str, str],
    groups: dict[str, str],
    super_admin_id: str,
) -> None:
    """Assign each SP to its relevant department group."""
    log.info("--- Step 8: SP-group assignments ---")

    for sp_name, group_name in SP_GROUP_MAP.items():
        sp_id = sp_ids[sp_name]
        group_id = groups[group_name]

        existing = database.sp_group_assignments.list_assignments_for_sp(tenant_id, sp_id)
        already_assigned = any(str(a["group_id"]) == group_id for a in existing)

        if not already_assigned:
            database.sp_group_assignments.create_assignment(
                tenant_id=tenant_id,
                tenant_id_value=tenant_id,
                sp_id=sp_id,
                group_id=group_id,
                assigned_by=super_admin_id,
            )
            log.info("Assigned '%s' -> '%s'", sp_name, group_name)
        else:
            log.info("Already assigned: '%s' -> '%s'", sp_name, group_name)


def step_9_identity_providers(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
) -> None:
    """Create identity providers with base groups and optional domain bindings."""
    log.info("--- Step 9: Identity providers ---")

    for idp_name, slug, domain in IDPS:
        entity_id = f"https://{slug}.example.com/saml/metadata"
        sso_url = f"https://{slug}.example.com/saml/sso"
        sp_entity_id = f"{BASE_URL}/saml/metadata/placeholder-{slug}"

        existing = database.saml.providers.get_identity_provider_by_entity_id(tenant_id, entity_id)
        if existing:
            idp_id = str(existing["id"])
            log.info("IdP exists: %s", idp_name)
        else:
            idp = database.saml.providers.create_identity_provider(
                tenant_id=tenant_id,
                tenant_id_value=tenant_id,
                name=idp_name,
                provider_type="generic",
                entity_id=entity_id,
                sso_url=sso_url,
                sp_entity_id=sp_entity_id,
                created_by=super_admin_id,
                attribute_mapping=ATTRIBUTE_MAPPING,
                is_enabled=True,
                trust_established=True,
            )
            if not idp:
                raise RuntimeError(f"Failed to create IdP: {idp_name}")
            idp_id = str(idp["id"])
            log.info("Created IdP: %s (id=%s)", idp_name, idp_id)

            create_idp_base_group(
                tenant_id=tenant_id,
                idp_id=idp_id,
                idp_name=idp_name,
            )

        # Domain binding (Cloudbridge IdP only)
        if domain:
            existing_domain = database.fetchone(
                tenant_id,
                "select id from tenant_privileged_domains where domain = :domain",
                {"domain": domain},
            )
            if existing_domain:
                domain_id = str(existing_domain["id"])
                log.info("Privileged domain exists: %s", domain)
            else:
                result = database.fetchone(
                    tenant_id,
                    """
                    insert into tenant_privileged_domains (tenant_id, domain, created_by)
                    values (:tenant_id, :domain, :created_by)
                    returning id
                    """,
                    {"tenant_id": tenant_id, "domain": domain, "created_by": super_admin_id},
                )
                if not result:
                    raise RuntimeError(f"Failed to create privileged domain: {domain}")
                domain_id = str(result["id"])
                log.info("Created privileged domain: %s", domain)

            existing_binding = database.fetchone(
                tenant_id,
                "select id from saml_idp_domain_bindings where domain_id = :domain_id",
                {"domain_id": domain_id},
            )
            if not existing_binding:
                database.execute(
                    tenant_id,
                    """
                    insert into saml_idp_domain_bindings (tenant_id, domain_id, idp_id, created_by)
                    values (:tenant_id, :domain_id, :idp_id, :created_by)
                    """,
                    {
                        "tenant_id": tenant_id,
                        "domain_id": domain_id,
                        "idp_id": idp_id,
                        "created_by": super_admin_id,
                    },
                )
                log.info("Bound domain '%s' to IdP '%s'", domain, idp_name)
            else:
                log.info("Domain binding exists: %s", domain)


def step_9b_oidc_connection(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
) -> None:
    """Seed an OIDC upstream connection for the Meridian Health fixture.

    Mirrors the SAML IdP seeding in step_9 so the upstream OIDC login flow is
    reachable by hand. Uses a generic preset with a placeholder issuer and
    discovery URL (no live external IdP is reachable from the dev seed).
    """
    log.info("--- Step 9b: OIDC connection ---")

    name = "Meridian OIDC"
    issuer = "https://oidc.meridian-health.dev"

    existing = database.oidc_upstream.get_connection_by_issuer(tenant_id, issuer)
    if existing:
        log.info("OIDC connection exists: %s", name)
        return

    conn = database.oidc_upstream.create_connection(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        name=name,
        provider_type="generic",
        issuer=issuer,
        discovery_url=f"{issuer}/.well-known/openid-configuration",
        created_by=super_admin_id,
        is_enabled=True,
        jit_provisioning=True,
    )
    if not conn:
        raise RuntimeError(f"Failed to create OIDC connection: {name}")
    log.info("Created OIDC connection: %s (id=%s)", name, conn["id"])


def step_10_idp_assertion_groups(
    log: logging.Logger,
    tenant_id: str,
    dept_user_ids: dict[str, list[str]],
) -> None:
    """Create IdP assertion groups and add sample members.

    Uses get_or_create_idp_group() which automatically wires each
    assertion group as a DAG child of its IdP umbrella group.
    """
    log.info("--- Step 10: IdP assertion groups ---")

    # Collect all bulk user IDs for sampling members into IdP groups
    all_user_ids: list[str] = []
    for uids in dept_user_ids.values():
        all_user_ids.extend(uids)

    for idp_name, slug, _domain in IDPS:
        group_names = IDP_ASSERTION_GROUPS.get(idp_name, [])
        if not group_names:
            continue

        entity_id = f"https://{slug}.example.com/saml/metadata"
        idp_row = database.saml.providers.get_identity_provider_by_entity_id(tenant_id, entity_id)
        if not idp_row:
            log.warning("IdP not found, skipping assertion groups: %s", idp_name)
            continue

        idp_id = str(idp_row["id"])

        for group_name in group_names:
            info = get_or_create_idp_group(tenant_id, idp_id, idp_name, group_name)
            group_id = info["id"]

            if info.get("created"):
                log.info("Created IdP assertion group: %s / %s", idp_name, group_name)
            else:
                log.info("IdP assertion group exists: %s / %s", idp_name, group_name)

            # Add a sample of members (5-10 users per assertion group)
            sample_size = min(random.randint(5, 10), len(all_user_ids))
            sample_ids = random.sample(all_user_ids, sample_size)
            database.groups.bulk_add_user_to_groups(tenant_id, tenant_id, sample_ids[0], [group_id])
            for uid in sample_ids[1:]:
                database.groups.bulk_add_user_to_groups(tenant_id, tenant_id, uid, [group_id])

    log.info("IdP assertion groups ready")


def step_11_domain_group_links(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
    groups: dict[str, str],
) -> None:
    """Link a group to the privileged domain for auto-assignment testing."""
    log.info("--- Step 11: Domain-group links ---")

    domain_row = database.fetchone(
        tenant_id,
        "select id from tenant_privileged_domains where domain = :domain",
        {"domain": EMAIL_DOMAIN},
    )
    if not domain_row:
        log.info("Privileged domain not found, skipping domain-group links")
        return

    domain_id = str(domain_row["id"])
    group_name = "All Staff"
    group_id = groups.get(group_name)
    if not group_id:
        log.info("Group '%s' not found, skipping domain-group links", group_name)
        return

    existing = database.fetchone(
        tenant_id,
        "select id from domain_group_links where domain_id = :domain_id and group_id = :group_id",
        {"domain_id": domain_id, "group_id": group_id},
    )
    if existing:
        log.info("Domain-group link exists: %s -> %s", EMAIL_DOMAIN, group_name)
        return

    database.execute(
        tenant_id,
        """
        insert into domain_group_links (tenant_id, domain_id, group_id, created_by)
        values (:tenant_id, :domain_id, :group_id, :created_by)
        """,
        {
            "tenant_id": tenant_id,
            "domain_id": domain_id,
            "group_id": group_id,
            "created_by": super_admin_id,
        },
    )
    log.info("Linked domain '%s' to group '%s'", EMAIL_DOMAIN, group_name)


def _docs_user_ids(tenant_id: str, count: int) -> list[str]:
    """A stable, varied handful of Meridian staff (members, hashed order)."""
    rows = database.fetchall(
        tenant_id,
        """
        select u.id from users u
        join user_emails ue on ue.user_id = u.id and ue.is_primary = true
        where u.role = 'member'
        order by md5(ue.email)
        limit :count
        """,
        {"count": count},
    )
    return [str(r["id"]) for r in rows]


def _ensure_docs_client(
    log: logging.Logger,
    tenant_id: str,
    super_admin_id: str,
    client_id: str,
    **fields: object,
) -> dict:
    """Create a normal OAuth2 client under a fixed client id, once."""
    existing = database.oauth2.get_client_by_client_id(tenant_id, client_id)
    if existing:
        log.info("OAuth2 app exists: %s", existing["name"])
        return existing
    created = database.oauth2.create_normal_client(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        created_by=super_admin_id,
        **fields,  # type: ignore[arg-type]
    )
    if not created:
        raise RuntimeError(f"Failed to create OAuth2 app: {client_id}")
    database.execute(
        tenant_id,
        "update oauth2_clients set client_id = :fixed where id = :id",
        {"fixed": client_id, "id": created["id"]},
    )
    database.oauth2.update_client_oidc_settings(
        tenant_id, client_id, oidc_enabled=True, available_to_all=True
    )
    log.info("Created OAuth2 app: %s (%s)", created["name"], client_id)
    return database.oauth2.get_client_by_client_id(tenant_id, client_id)  # type: ignore[return-value]


def step_12_docs_oauth2_apps(log: logging.Logger, tenant_id: str, super_admin_id: str) -> None:
    """OIDC apps and their state for the docs screenshots.

    Two apps: a web portal (pairwise subjects, back-channel logout) and a
    public device-only client. The admin has allowed part of the portal's
    scopes, the portal has recent logout deliveries, and the device client has
    a pending sign-in under a known code. The time-relative state is reset on
    every run so screenshots always read "minutes ago".
    """
    log.info("--- Step 12: Docs OAuth2 apps ---")

    portal = _ensure_docs_client(
        log,
        tenant_id,
        super_admin_id,
        DOCS_PORTAL_CLIENT_ID,
        name="Meridian Care Portal",
        description="Patient and staff portal",
        redirect_uris=[f"{DOCS_PORTAL_HOST}/callback"],
        post_logout_redirect_uris=[f"{DOCS_PORTAL_HOST}/"],
        backchannel_logout_uri=f"{DOCS_PORTAL_HOST}/oidc/backchannel-logout",
    )
    database.execute(
        tenant_id,
        "update oauth2_clients set subject_type = 'pairwise' where id = :id",
        {"id": portal["id"]},
    )
    display = _ensure_docs_client(
        log,
        tenant_id,
        super_admin_id,
        DOCS_DISPLAY_CLIENT_ID,
        name="Meridian Ward Display",
        description="Ward boards and bedside displays",
        redirect_uris=[],
        device_grant_enabled=True,
        is_public=True,
    )

    # The admin allowed sign-in and profile before; email is new.
    database.execute(
        tenant_id,
        "delete from oauth2_consent_grants where client_id = :client and user_id = :user",
        {"client": portal["id"], "user": super_admin_id},
    )
    database.oauth2.upsert_consent_grant(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        client_id=str(portal["id"]),
        user_id=super_admin_id,
        scopes=["openid", "profile"],
    )

    # Finished deliveries only: the worker claims pending ones.
    database.execute(
        tenant_id,
        "delete from oidc_backchannel_logout_deliveries where client_id = :client",
        {"client": portal["id"]},
    )
    outcomes = [
        ("delivered", 1, 200, None, 4),
        ("delivered", 1, 200, None, 12),
        ("failed", 5, 503, "http_503", 38),
        ("delivered", 2, 200, None, 55),
        ("delivered", 1, 200, None, 71),
    ]
    for user_id, (status, attempts, http, error, minutes) in zip(
        _docs_user_ids(tenant_id, len(outcomes)), outcomes, strict=True
    ):
        database.execute(
            tenant_id,
            f"""
            insert into oidc_backchannel_logout_deliveries (
                tenant_id, client_id, sub, issuer, status, attempts, last_http_status,
                last_error, created_at, last_attempt_at, completed_at
            ) values (
                :tenant_id, :client, :sub, :issuer, :status, :attempts, :http, :error,
                now() - interval '{minutes} minutes', now() - interval '{minutes - 1} minutes',
                now() - interval '{minutes - 1} minutes'
            )
            """,
            {
                "tenant_id": tenant_id,
                "client": portal["id"],
                "sub": user_id,
                "issuer": BASE_URL,
                "status": status,
                "attempts": attempts,
                "http": http,
                "error": error,
            },
        )
    log.info("Reset back-channel logout deliveries: %d", len(outcomes))

    # A pending device sign-in that outlives the 10-minute default, so the
    # confirm page can be captured any time after seeding.
    lookup = oauth2.token_lookup(DOCS_DEVICE_USER_CODE)
    database.execute(
        tenant_id,
        "delete from oauth2_device_codes where user_code_lookup = :lookup",
        {"lookup": lookup},
    )
    device_lookup = oauth2.token_lookup(oauth2.generate_opaque_token("device"))
    database.execute(
        tenant_id,
        """
        insert into oauth2_device_codes (
            tenant_id, client_id, device_code_hash, device_code_lookup,
            user_code_lookup, scope, poll_interval, expires_at
        ) values (
            :tenant_id, :client, :device, :device, :lookup, 'openid profile',
            :interval, now() + interval '30 days'
        )
        """,
        {
            "tenant_id": tenant_id,
            "client": display["id"],
            "device": device_lookup,
            "lookup": lookup,
            "interval": oauth2.DEVICE_POLL_INTERVAL_SECONDS,
        },
    )
    log.info("Reset pending device sign-in: %s", oauth2.format_user_code(DOCS_DEVICE_USER_CODE))


def step_13_docs_client_registration(
    log: logging.Logger, tenant_id: str, super_admin_id: str
) -> None:
    """Client registration on with tokens required, plus two initial tokens."""
    log.info("--- Step 13: Docs client registration ---")

    database.oauth2.upsert_registration_settings(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        policy="token_required",
        default_access="none",
        updated_by=super_admin_id,
    )
    existing = {t["name"] for t in database.oauth2.list_initial_access_tokens(tenant_id)}
    for name, days in [("Partner onboarding", 30), ("Lab integrations", 7)]:
        if name in existing:
            log.info("Initial access token exists: %s", name)
            continue
        token = secrets.token_urlsafe(32)
        database.oauth2.create_initial_access_token(
            tenant_id=tenant_id,
            tenant_id_value=tenant_id,
            name=name,
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            created_by=super_admin_id,
            expires_at=datetime.now(UTC) + timedelta(days=days),
        )
        log.info("Created initial access token: %s", name)


def step_14_docs_outbound_scim(
    log: logging.Logger, tenant_id: str, super_admin_id: str, sp_ids: dict[str, str]
) -> None:
    """Outbound SCIM mid-rotation with mixed sync history on one SP.

    Reset on every run: earlier tokens are revoked, then an old token due to
    expire and its fresh replacement are created, and the sync log is
    replaced. SCIM stays disabled on the SP, so nothing is ever pushed.
    """
    log.info("--- Step 14: Docs outbound SCIM ---")
    sp_id = sp_ids[DOCS_SCIM_SP]

    database.service_providers.update_service_provider(
        tenant_id,
        sp_id,
        scim_enabled=False,
        scim_target_url=DOCS_SCIM_TARGET,
        scim_kind="generic",
    )

    database.execute(
        tenant_id,
        """
        update sp_scim_credentials set revoked_at = now()
        where sp_id = :sp and (revoked_at is null or revoked_at > now())
        """,
        {"sp": sp_id},
    )
    old = database.scim_credentials.create_credential(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        sp_id=sp_id,
        created_by_user_id=super_admin_id,
        encrypted_plaintext=encrypt_token(secrets.token_urlsafe(32)),
    )
    database.execute(
        tenant_id,
        """
        update sp_scim_credentials
        set created_at = now() - interval '90 days',
            last_used_at = now() - interval '25 minutes',
            revoked_at = now() + interval '22 hours'
        where id = :id
        """,
        {"id": old["id"]},
    )
    new = database.scim_credentials.create_credential(
        tenant_id=tenant_id,
        tenant_id_value=tenant_id,
        sp_id=sp_id,
        created_by_user_id=super_admin_id,
        encrypted_plaintext=encrypt_token(secrets.token_urlsafe(32)),
    )
    database.execute(
        tenant_id,
        """
        update sp_scim_credentials
        set created_at = now() - interval '2 hours', last_used_at = now() - interval '6 minutes'
        where id = :id
        """,
        {"id": new["id"]},
    )
    log.info("Reset SCIM tokens on %s: one rotating out, one active", DOCS_SCIM_SP)

    database.execute(tenant_id, "delete from scim_sync_log where sp_id = :sp", {"sp": sp_id})
    users = _docs_user_ids(tenant_id, 6)
    group = database.fetchone(tenant_id, "select id from groups order by name limit 1", {})
    if not group:
        raise RuntimeError("No groups to reference in the SCIM sync log")
    rows = [
        ("user", users[0], "done", 1, None, 3),
        ("group", str(group["id"]), "done", 1, None, 7),
        ("user", users[1], "failed", 2, "retryable http=503 Service Unavailable", 11),
        ("user", users[2], "done", 1, "already_absent: DELETE returned 404", 18),
        ("user", users[3], "dead_letter", 1, "permanent http=400 invalidValue: userName", 26),
        ("user", users[4], "done", 1, None, 34),
        ("user", users[5], "done", 2, None, 45),
    ]
    for resource_type, resource_id, status, attempt, error, minutes in rows:
        database.execute(
            tenant_id,
            f"""
            insert into scim_sync_log (
                tenant_id, sp_id, resource_type, resource_id, status, attempt, error,
                started_at, completed_at, created_at
            ) values (
                :tenant_id, :sp, :type, :resource, :status, :attempt, :error,
                now() - interval '{minutes} minutes',
                now() - interval '{minutes} minutes' + interval '2 seconds',
                now() - interval '{minutes} minutes'
            )
            """,
            {
                "tenant_id": tenant_id,
                "sp": sp_id,
                "type": resource_type,
                "resource": resource_id,
                "status": status,
                "attempt": attempt,
                "error": error,
            },
        )
    log.info("Reset SCIM sync log on %s: %d rows", DOCS_SCIM_SP, len(rows))

    # The dead-letter row above, parked in the queue so the panel's counter
    # and Retry button agree with the log. The worker skips dead-lettered rows.
    database.execute(tenant_id, "delete from scim_push_queue where sp_id = :sp", {"sp": sp_id})
    database.execute(
        tenant_id,
        """
        insert into scim_push_queue (
            tenant_id, sp_id, resource_type, resource_id, enqueued_at, attempts,
            last_error, dead_letter_at
        ) values (
            :tenant_id, :sp, 'user', :resource, now() - interval '26 minutes', 1,
            'permanent http=400 invalidValue: userName', now() - interval '26 minutes'
        )
        """,
        {"tenant_id": tenant_id, "sp": sp_id, "resource": users[3]},
    )


def _print_summary(log: logging.Logger, tenant_id: str) -> None:
    user_count = database.fetchone(tenant_id, "select count(*) as n from users", {})
    group_count = database.fetchone(tenant_id, "select count(*) as n from groups", {})
    sp_count = database.fetchone(tenant_id, "select count(*) as n from service_providers", {})
    idp_count = database.fetchone(
        tenant_id, "select count(*) as n from saml_identity_providers", {}
    )
    oidc_count = database.fetchone(tenant_id, "select count(*) as n from oidc_idp_connections", {})

    log.info("")
    log.info("=" * 60)
    log.info("Meridian Health Seed Complete")
    log.info("=" * 60)
    log.info("")
    log.info("Tenant:    %s", BASE_URL)
    log.info("Login:     %s/login", BASE_URL)
    log.info("")
    log.info("Users:     %d", user_count["n"] if user_count else 0)
    log.info("Groups:    %d", group_count["n"] if group_count else 0)
    log.info("SPs:       %d", sp_count["n"] if sp_count else 0)
    log.info("IdPs:      %d", idp_count["n"] if idp_count else 0)
    log.info("OIDC IdPs: %d", oidc_count["n"] if oidc_count else 0)
    log.info("")
    log.info("Password:  %s  (all users)", DEV_PASSWORD)
    log.info("")
    log.info("Key accounts:")
    log.info("  admin@%s  (super_admin)", EMAIL_DOMAIN)
    log.info("  admin.clinical@%s  (admin)", EMAIL_DOMAIN)
    log.info("  admin.hr@%s  (admin)", EMAIL_DOMAIN)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Seed the Meridian Health dev tenant."""
    if not IS_DEV:
        sys.exit("ERROR: seed_dev.py requires IS_DEV=true. Refusing to run.")

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    log = logging.getLogger("seed_dev")

    log.info("Seeding Meridian Health dev environment...")

    # Hash password once (argon2 is slow; avoid per-user hashing)
    log.info("Hashing password...")
    password_hash = utils.password.hash_password(DEV_PASSWORD)

    try:
        tenant_id = step_1_tenant(log)
        super_admin_id, admin_ids = step_2_admin_users(log, tenant_id, password_hash)
        existing_emails = _get_existing_emails(tenant_id)
        dept_user_ids = step_3_bulk_users(log, tenant_id, password_hash, existing_emails)
        groups = step_4_groups(log, tenant_id, super_admin_id)
        step_5_group_hierarchy(log, tenant_id, groups)
        step_6_group_memberships(log, tenant_id, groups, super_admin_id, admin_ids, dept_user_ids)
        sp_ids = step_7_service_providers(log, tenant_id, super_admin_id)
        step_8_sp_group_assignments(log, tenant_id, sp_ids, groups, super_admin_id)
        step_9_identity_providers(log, tenant_id, super_admin_id)
        step_9b_oidc_connection(log, tenant_id, super_admin_id)
        step_10_idp_assertion_groups(log, tenant_id, dept_user_ids)
        step_11_domain_group_links(log, tenant_id, super_admin_id, groups)
        step_12_docs_oauth2_apps(log, tenant_id, super_admin_id)
        step_13_docs_client_registration(log, tenant_id, super_admin_id)
        step_14_docs_outbound_scim(log, tenant_id, super_admin_id, sp_ids)
        _print_summary(log, tenant_id)
    finally:
        # Close the pool explicitly; leaving it to the interpreter's shutdown
        # raises PythonFinalizationError from the pool's worker threads.
        database.close_pool()


if __name__ == "__main__":
    main()
