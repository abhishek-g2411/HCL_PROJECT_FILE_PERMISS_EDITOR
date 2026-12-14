"""Context-based permission risk classifier.

Scores permissions alongside file category, ownership, and platform details
(Critical, High, Medium, Low, or Secure) to cut down false positives.
"""

from __future__ import annotations

import os
from typing import List, Tuple

from modules.models import AclEntry, PermissionInfo, RiskIssue, ScanFinding


# Broad/untrusted Windows SIDs
SID_EVERYONE = "S-1-1-0"
SID_ANONYMOUS = "S-1-5-7"
SID_AUTHENTICATED_USERS = "S-1-5-11"
SID_USERS = "S-1-5-32-545"
SID_GUESTS = "S-1-5-32-546"

# Expected administrative/system Windows SIDs
TRUSTED_SYSTEM_SIDS = {
    "S-1-5-18",      # NT AUTHORITY\SYSTEM
    "S-1-5-32-544",  # BUILTIN\Administrators
    "S-1-3-0",       # CREATOR OWNER
    "S-1-5-19",      # LOCAL SERVICE
    "S-1-5-20",      # NETWORK SERVICE
}

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Secure": 0}


def _has_write_capability(rights: List[str]) -> bool:
    return any(r in ("Full Control", "Write", "Delete", "Change Permissions", "Take Ownership") for r in rights)


def _has_full_or_dac_capability(rights: List[str]) -> bool:
    return any(r in ("Full Control", "Change Permissions", "Take Ownership") for r in rights)


def _has_read_capability(rights: List[str]) -> bool:
    return any(r in ("Full Control", "Read") for r in rights)


def _has_exec_capability(rights: List[str]) -> bool:
    return any(r in ("Full Control", "Execute") for r in rights)


class RiskEngine:
    """Classifies file/folder permission misconfigurations and generates clear explanations."""

    def evaluate(
        self,
        name: str,
        full_path: str,
        is_dir: bool,
        file_type: str,
        size_bytes: int,
        created_at: str,
        modified_at: str,
        perm_info: PermissionInfo,
        inaccessible: bool = False,
        access_error: str = "",
    ) -> ScanFinding:
        """Produce a ScanFinding with risk level, numeric score, and 4-part explanations."""
        issues: List[RiskIssue] = []

        if inaccessible or perm_info.inspection_error:
            err_detail = perm_info.inspection_error or access_error or "Permission denied by OS."
            issues.append(
                RiskIssue(
                    title="Inaccessible File or Folder",
                    severity="Low",
                    score_contribution=20,
                    detected_permission=f"Unable to inspect ACL/metadata ({err_detail})",
                    danger_explanation=(
                        "Files or folders that block auditing cannot be verified for hidden misconfigurations "
                        "or unauthorized modifications without elevated inspection."
                    ),
                    violated_principle="Auditability & Visibility (Defense in Depth)",
                    recommended_action=(
                        "Verify whether this path belongs to a protected account or system service; "
                        "audit manually as owner/administrator if required."
                    ),
                )
            )
            return ScanFinding(
                name=name,
                full_path=full_path,
                is_dir=is_dir,
                file_type=file_type,
                size_bytes=size_bytes,
                created_at=created_at,
                modified_at=modified_at,
                owner=perm_info.owner,
                current_permissions=perm_info.summary or "Inaccessible",
                risk_level="Low",
                risk_score=20,
                issue_description="Inaccessible during standard-privilege scan.",
                recommended_action="Verify ownership or audit with appropriate permissions.",
                recommended_config="Manual review required (access denied)",
                issues=issues,
                permission_info=perm_info,
                inaccessible=True,
            )

        if perm_info.platform_name == "Windows":
            issues.extend(self._evaluate_windows_aces(full_path, is_dir, file_type, perm_info))
        else:
            issues.extend(self._evaluate_posix_mode(full_path, is_dir, file_type, perm_info))

        if not issues:
            return ScanFinding(
                name=name,
                full_path=full_path,
                is_dir=is_dir,
                file_type=file_type,
                size_bytes=size_bytes,
                created_at=created_at,
                modified_at=modified_at,
                owner=perm_info.owner,
                current_permissions=perm_info.summary,
                risk_level="Secure",
                risk_score=0,
                issue_description="Permissions align with Least Privilege for this file context.",
                recommended_action="No action required.",
                recommended_config="Current configuration is appropriate.",
                issues=[],
                permission_info=perm_info,
                inaccessible=False,
            )

        highest_sev = max(issues, key=lambda i: SEVERITY_RANK[i.severity]).severity
        raw_score = sum(i.score_contribution for i in issues)
        # Keep score aligned with highest severity floor and capped at 100
        floor = {"Critical": 85, "High": 65, "Medium": 40, "Low": 15}[highest_sev]
        risk_score = min(100, max(floor, raw_score))

        # Deduplicate summaries cleanly
        primary = max(issues, key=lambda i: (SEVERITY_RANK[i.severity], i.score_contribution))
        if len(issues) == 1:
            issue_desc = primary.title
        else:
            issue_desc = f"{primary.title} (+{len(issues) - 1} more)"

        recommended_config = self._build_recommended_config(is_dir, file_type, perm_info)

        return ScanFinding(
            name=name,
            full_path=full_path,
            is_dir=is_dir,
            file_type=file_type,
            size_bytes=size_bytes,
            created_at=created_at,
            modified_at=modified_at,
            owner=perm_info.owner,
            current_permissions=perm_info.summary,
            risk_level=highest_sev,
            risk_score=risk_score,
            issue_description=issue_desc,
            recommended_action=primary.recommended_action,
            recommended_config=recommended_config,
            issues=issues,
            permission_info=perm_info,
            inaccessible=False,
        )

    def _evaluate_windows_aces(
        self,
        full_path: str,
        is_dir: bool,
        file_type: str,
        perm_info: PermissionInfo,
    ) -> List[RiskIssue]:
        issues: List[RiskIssue] = []
        path_lower = full_path.lower()
        in_public_dir = "\\users\\public\\" in path_lower

        # Track explicitly denied SIDs so we don't flag a principal that is explicitly denied
        denied_sids = {
            ace.sid for ace in perm_info.aces
            if ace.access_type == "Deny" and _has_write_capability(ace.rights)
        }

        for ace in perm_info.aces:
            if ace.access_type != "Allow":
                continue

            sid = ace.sid
            # Owner, SYSTEM, Administrators, and CREATOR OWNER are expected
            if sid == perm_info.owner_sid or sid in TRUSTED_SYSTEM_SIDS:
                continue
            if sid.startswith("S-1-5-80-"):  # NT SERVICE
                continue

            rights = ace.rights
            is_world_principal = sid in (SID_EVERYONE, SID_ANONYMOUS, SID_GUESTS)
            is_broad_user_principal = sid in (SID_USERS, SID_AUTHENTICATED_USERS)

            if is_world_principal and sid not in denied_sids:
                if _has_write_capability(rights):
                    if file_type in ("Executable/Script", "Sensitive/Config") or is_dir:
                        sev = "Critical"
                        score = 92 if _has_full_or_dac_capability(rights) else 86
                    else:
                        sev = "High"
                        score = 76 if _has_full_or_dac_capability(rights) else 68

                    issues.append(
                        RiskIssue(
                            title=f"{ace.principal} has {ace.rights_summary} access",
                            severity=sev,
                            score_contribution=score,
                            detected_permission=f"{ace.principal} ({sid}): Allow {ace.rights_summary}",
                            danger_explanation=(
                                f"Granting '{ace.principal}' {ace.rights_summary} on a {file_type.lower()} allows "
                                "any local or anonymous account to tamper with, replace, or delete this resource, "
                                "creating a risk of malware planting, data tampering, or privilege escalation."
                            ),
                            violated_principle="Principle of Least Privilege & Integrity Protection",
                            recommended_action=(
                                f"Remove '{ace.principal}' write/full permissions and restrict modification "
                                "to the owner and Administrators."
                            ),
                        )
                    )
                elif _has_read_capability(rights):
                    if file_type == "Sensitive/Config":
                        issues.append(
                            RiskIssue(
                                title=f"Sensitive file readable by {ace.principal}",
                                severity="Critical",
                                score_contribution=88,
                                detected_permission=f"{ace.principal}: Allow {ace.rights_summary}",
                                danger_explanation=(
                                    "Keys, credentials, databases, or environment files readable by Everyone/Guests "
                                    "can leak secrets to unauthorized users or compromised processes."
                                ),
                                violated_principle="Confidentiality & Principle of Least Privilege",
                                recommended_action=(
                                    f"Disable inheritance if inherited and remove '{ace.principal}' completely "
                                    "so only the owner and SYSTEM can read this file."
                                ),
                            )
                        )
                    elif not in_public_dir:
                        issues.append(
                            RiskIssue(
                                title=f"Broad read access granted to {ace.principal}",
                                severity="Medium",
                                score_contribution=45,
                                detected_permission=f"{ace.principal}: Allow {ace.rights_summary}",
                                danger_explanation=(
                                    f"'{ace.principal}' can read this {file_type.lower()} even outside a public share, "
                                    "exposing potentially private content to every account on the system."
                                ),
                                violated_principle="Principle of Least Privilege",
                                recommended_action=(
                                    f"Remove '{ace.principal}' unless intentional sharing is required."
                                ),
                            )
                        )

            elif is_broad_user_principal and sid not in denied_sids:
                if _has_write_capability(rights):
                    if file_type in ("Executable/Script", "Sensitive/Config") or is_dir:
                        sev = "High"
                        score = 75
                    else:
                        sev = "Medium"
                        score = 52
                    issues.append(
                        RiskIssue(
                            title=f"All standard users ({ace.principal}) can modify {file_type.lower()}",
                            severity=sev,
                            score_contribution=score,
                            detected_permission=f"{ace.principal}: Allow {ace.rights_summary}",
                            danger_explanation=(
                                f"Standard non-owner accounts in '{ace.principal}' have write/modify rights. "
                                "If a privileged user or automated script runs or reads this item, another local "
                                "user could alter it (local privilege escalation or tampering risk)."
                            ),
                            violated_principle="Principle of Least Privilege & Separation of Duties",
                            recommended_action=(
                                f"Revoke write/modify rights for '{ace.principal}' and keep write access "
                                "restricted to the file owner and Administrators."
                            ),
                        )
                    )
                elif _has_read_capability(rights) and file_type == "Sensitive/Config":
                    issues.append(
                        RiskIssue(
                            title=f"Sensitive file readable by {ace.principal}",
                            severity="High",
                            score_contribution=70,
                            detected_permission=f"{ace.principal}: Allow {ace.rights_summary}",
                            danger_explanation=(
                                "Sensitive configuration, key, or database files should not be readable by all "
                                "authenticated/local users on a multi-user machine."
                            ),
                            violated_principle="Confidentiality & Principle of Least Privilege",
                            recommended_action=(
                                f"Remove '{ace.principal}' read access and restrict to Owner, SYSTEM, and Administrators."
                            ),
                        )
                    )
                elif _has_read_capability(rights) and not ace.is_inherited and not in_public_dir:
                    issues.append(
                        RiskIssue(
                            title=f"Explicit broad read access for {ace.principal}",
                            severity="Low",
                            score_contribution=22,
                            detected_permission=f"{ace.principal}: Explicit Allow {ace.rights_summary}",
                            danger_explanation=(
                                "An explicit read rule grants access to all local/authenticated users. "
                                "Review whether private files truly need broad read visibility."
                            ),
                            violated_principle="Principle of Least Privilege",
                            recommended_action=(
                                f"Remove explicit '{ace.principal}' read rule if the file is private."
                            ),
                        )
                    )

            else:
                # Non-standard custom user/group with Change Permissions / Take Ownership
                if _has_full_or_dac_capability(rights) and not ace.is_inherited:
                    issues.append(
                        RiskIssue(
                            title=f"Non-owner ({ace.principal}) has Full Control / ACL modification rights",
                            severity="Medium",
                            score_contribution=50,
                            detected_permission=f"{ace.principal}: Allow {ace.rights_summary}",
                            danger_explanation=(
                                "Granting Change Permissions or Take Ownership to another user allows them to "
                                "revoke the owner's access or grant access to third parties."
                            ),
                            violated_principle="Separation of Duties & Principle of Least Privilege",
                            recommended_action=(
                                f"Downgrade '{ace.principal}' to Read or Modify only if collaboration is needed."
                            ),
                        )
                    )

        return issues

    def _evaluate_posix_mode(
        self,
        full_path: str,
        is_dir: bool,
        file_type: str,
        perm_info: PermissionInfo,
    ) -> List[RiskIssue]:
        issues: List[RiskIssue] = []
        if not perm_info.posix_mode_octal:
            return issues

        mode = int(perm_info.posix_mode_octal, 8)
        is_sticky = bool(mode & 0o1000)

        if perm_info.has_suid_sgid and perm_info.is_world_writable:
            issues.append(
                RiskIssue(
                    title="SUID/SGID file is world-writable",
                    severity="Critical",
                    score_contribution=98,
                    detected_permission=f"{perm_info.posix_mode_symbolic} ({perm_info.posix_mode_octal})",
                    danger_explanation=(
                        "A world-writable file with SUID/SGID bits lets any local user overwrite the binary/script "
                        "and execute arbitrary code with the owner's elevated privileges."
                    ),
                    violated_principle="Privilege Separation & Least Privilege",
                    recommended_action="Immediately remove world-write and SUID/SGID bits (e.g., chmod 0755 or 0700).",
                )
            )

        if perm_info.is_world_writable and not (is_dir and is_sticky):
            sev = "Critical" if file_type in ("Executable/Script", "Sensitive/Config") or is_dir else "High"
            score = 90 if sev == "Critical" else 72
            issues.append(
                RiskIssue(
                    title="World-writable permissions (o+w)",
                    severity=sev,
                    score_contribution=score,
                    detected_permission=f"Others have Write ({perm_info.posix_mode_symbolic}, {perm_info.posix_mode_octal})",
                    danger_explanation=(
                        "Any local user account can modify, corrupt, or replace this file/folder."
                    ),
                    violated_principle="Principle of Least Privilege & Integrity",
                    recommended_action="Remove world-write permission (chmod o-w).",
                )
            )

        if file_type == "Sensitive/Config" and (mode & 0o044):
            sev = "Critical" if (mode & 0o004) else "High"
            score = 88 if sev == "Critical" else 70
            issues.append(
                RiskIssue(
                    title="Sensitive file readable by group/others",
                    severity=sev,
                    score_contribution=score,
                    detected_permission=f"{perm_info.posix_mode_symbolic} ({perm_info.posix_mode_octal})",
                    danger_explanation=(
                        "Secrets, private keys, or configuration credentials can be read by non-owners."
                    ),
                    violated_principle="Confidentiality & Principle of Least Privilege",
                    recommended_action="Restrict sensitive files to owner read/write only (chmod 600).",
                )
            )

        if (mode & 0o020) and file_type in ("Executable/Script", "Sensitive/Config"):
            issues.append(
                RiskIssue(
                    title="Group-writable sensitive or executable item (g+w)",
                    severity="Medium",
                    score_contribution=48,
                    detected_permission=f"Group has Write ({perm_info.posix_mode_octal})",
                    danger_explanation=(
                        "Group members can modify executables or sensitive configs, expanding the blast radius."
                    ),
                    violated_principle="Principle of Least Privilege",
                    recommended_action="Remove group write permission (chmod g-w).",
                )
            )

        if not is_dir and file_type in ("Document", "Sensitive/Config") and (mode & 0o111):
            issues.append(
                RiskIssue(
                    title="Unnecessary execute bit on non-executable file",
                    severity="Medium",
                    score_contribution=42,
                    detected_permission=f"Execute bit set ({perm_info.posix_mode_symbolic}, {perm_info.posix_mode_octal})",
                    danger_explanation=(
                        "Documents and config files should not carry execute bits, which can lead to accidental "
                        "script execution."
                    ),
                    violated_principle="Principle of Least Privilege & Attack Surface Reduction",
                    recommended_action="Remove execute bits (chmod a-x or chmod 600/644).",
                )
            )

        if not is_dir and file_type == "Document" and (mode & 0o004):
            issues.append(
                RiskIssue(
                    title="World-readable document (o+r)",
                    severity="Low",
                    score_contribution=20,
                    detected_permission=f"Others have Read ({perm_info.posix_mode_octal})",
                    danger_explanation="All local users can read this document.",
                    violated_principle="Principle of Least Privilege",
                    recommended_action="Consider chmod 640 or 600 for private documents.",
                )
            )

        return issues

    def _build_recommended_config(
        self,
        is_dir: bool,
        file_type: str,
        perm_info: PermissionInfo,
    ) -> str:
        if perm_info.platform_name == "Windows":
            owner_short = perm_info.owner or "Owner"
            if file_type == "Sensitive/Config":
                return (
                    f"Disable inheritance; grant {owner_short}: Full Control, SYSTEM: Full Control, "
                    "Administrators: Full Control; remove Everyone, Guests, Users, and Authenticated Users."
                )
            if is_dir:
                return (
                    f"Grant {owner_short}: Full Control (OI)(CI), SYSTEM: Full Control, Administrators: Full Control; "
                    "remove Everyone/Users write permissions."
                )
            return (
                f"Grant {owner_short}: Full Control, SYSTEM: Full Control, Administrators: Full Control; "
                "remove Everyone and broad non-owner write/read ACEs."
            )
        else:
            if is_dir:
                return "chmod 700 (private folder) or chmod 750 (group-shared read)"
            if file_type == "Sensitive/Config":
                return "chmod 600 (owner read/write only)"
            if file_type == "Executable/Script":
                return "chmod 700 or 750 (no group/world write)"
            return "chmod 600 or 640 (no execute bit, no world write)"
