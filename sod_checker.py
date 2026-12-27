#!/usr/bin/env python3
"""Offline, input-driven segregation-of-duties checker for synthetic examples."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


class InputError(ValueError):
    """Raised when an input file is incomplete or inconsistent."""


def _read_rows(path: str | Path, required: tuple[str, ...]) -> list[dict[str, str]]:
    try:
        with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise InputError(f"{path}: arquivo CSV vazio ou sem cabeçalho.")
            headers = [header.strip() if header else "" for header in reader.fieldnames]
            if len(set(headers)) != len(headers):
                raise InputError(f"{path}: há nomes de coluna repetidos.")
            missing = [name for name in required if name not in headers]
            if missing:
                raise InputError(f"{path}: faltam as colunas obrigatórias: {', '.join(missing)}.")
            reader.fieldnames = headers
            result: list[dict[str, str]] = []
            for line_no, row in enumerate(reader, start=2):
                if row is None or all(value is None or not value.strip() for value in row.values()):
                    continue
                normalized = {key: (value or "").strip() for key, value in row.items() if key is not None}
                absent = [name for name in required if not normalized.get(name)]
                if absent:
                    raise InputError(f"{path}: linha {line_no}: valor obrigatório vazio ({', '.join(absent)}).")
                result.append(normalized)
            return result
    except OSError as exc:
        raise InputError(f"Não foi possível ler {path}: {exc}") from exc
    except UnicodeError as exc:
        raise InputError(f"{path}: arquivo não está em UTF-8 válido: {exc}") from exc
    except csv.Error as exc:
        raise InputError(f"{path}: CSV inválido: {exc}") from exc


def load_inputs(assignments_path: str | Path, role_permissions_path: str | Path,
                rules_path: str | Path) -> tuple[dict[str, set[str]], dict[str, set[str]], list[dict[str, str]]]:
    assignment_rows = _read_rows(assignments_path, ("user_id", "role_id"))
    permission_rows = _read_rows(role_permissions_path, ("role_id", "permission_id"))
    rule_rows = _read_rows(rules_path, ("rule_id", "permission_a", "permission_b", "severity", "description"))

    assignments: dict[str, set[str]] = defaultdict(set)
    for row in assignment_rows:
        assignments[row["user_id"]].add(row["role_id"])
    role_permissions: dict[str, set[str]] = defaultdict(set)
    for row in permission_rows:
        role_permissions[row["role_id"]].add(row["permission_id"])

    if not assignments:
        raise InputError(f"{assignments_path}: nenhuma atribuição de papel foi fornecida.")
    if not role_permissions:
        raise InputError(f"{role_permissions_path}: nenhum vínculo papel-permissão foi fornecido.")
    if not rule_rows:
        raise InputError(f"{rules_path}: nenhuma regra de conflito foi fornecida.")

    unknown_roles = sorted({role for roles in assignments.values() for role in roles if role not in role_permissions})
    if unknown_roles:
        raise InputError("Papéis atribuídos sem mapeamento em role_permissions.csv: " + ", ".join(unknown_roles) + ".")

    seen_rule_ids: set[str] = set()
    known_permissions = {permission for permissions in role_permissions.values() for permission in permissions}
    for row in rule_rows:
        if row["rule_id"] in seen_rule_ids:
            raise InputError(f"{rules_path}: identificador de regra duplicado: {row['rule_id']}.")
        seen_rule_ids.add(row["rule_id"])
        if row["permission_a"] == row["permission_b"]:
            raise InputError(f"{rules_path}: {row['rule_id']} compara a mesma permissão consigo mesma.")
        absent_permissions = [p for p in (row["permission_a"], row["permission_b"]) if p not in known_permissions]
        if absent_permissions:
            raise InputError(f"{rules_path}: {row['rule_id']} referencia permissão sem mapeamento: {', '.join(absent_permissions)}.")

    return dict(assignments), dict(role_permissions), rule_rows


def analyze(assignments: dict[str, set[str]], role_permissions: dict[str, set[str]],
            rules: list[dict[str, str]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for user_id in sorted(assignments):
        user_roles = assignments[user_id]
        permission_roles: dict[str, set[str]] = defaultdict(set)
        for role in user_roles:
            for permission in role_permissions[role]:
                permission_roles[permission].add(role)
        for rule in rules:
            perm_a, perm_b = rule["permission_a"], rule["permission_b"]
            if perm_a in permission_roles and perm_b in permission_roles:
                findings.append({
                    "user_id": user_id,
                    "rule_id": rule["rule_id"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "permission_a": perm_a,
                    "roles_for_a": sorted(permission_roles[perm_a]),
                    "permission_b": perm_b,
                    "roles_for_b": sorted(permission_roles[perm_b]),
                })
    findings.sort(key=lambda item: (item["user_id"], item["rule_id"], item["permission_a"], item["permission_b"]))
    return {
        "summary": {
            "users_checked": len(assignments),
            "roles_assigned": sum(len(roles) for roles in assignments.values()),
            "role_permission_links": sum(len(perms) for perms in role_permissions.values()),
            "rules_checked": len(rules),
            "findings": len(findings),
        },
        "findings": findings,
        "limitations": [
            "Demonstração educacional com regras e dados de exemplo; não é produto oficial SAP.",
            "Os identificadores e conflitos são definidos pelos CSVs. Nenhuma transação, papel ou regra standard SAP é presumida.",
            "O resultado considera apenas papéis e permissões explícitos nos arquivos; não modela contexto organizacional, acessos indiretos, controles compensatórios ou risco residual.",
            "Um apontamento é uma combinação a revisar, não prova de abuso, violação ou acesso efetivo em um sistema real.",
        ],
    }


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Relatório demonstrativo de conflitos SoD", "",
        f"- Usuários analisados: **{summary['users_checked']}**",
        f"- Atribuições usuário-papel: **{summary['roles_assigned']}**",
        f"- Vínculos papel-permissão: **{summary['role_permission_links']}**",
        f"- Regras avaliadas: **{summary['rules_checked']}**",
        f"- Combinações sinalizadas: **{summary['findings']}**", "",
    ]
    if report["findings"]:
        lines += ["## Itens para revisão", "", "| Usuário | Regra | Severidade | Conflito | Permissões e papéis |", "|---|---|---|---|---|"]
        for item in report["findings"]:
            conflict = f"{item['description']} ({item['permission_a']} × {item['permission_b']})"
            roles = f"{item['permission_a']}: {', '.join(item['roles_for_a'])}; {item['permission_b']}: {', '.join(item['roles_for_b'])}"
            lines.append(f"| {_md(item['user_id'])} | {_md(item['rule_id'])} | {_md(item['severity'])} | {_md(conflict)} | {_md(roles)} |")
    else:
        lines += ["## Resultado", "", "Nenhuma combinação definida nas regras foi encontrada nos papéis atribuídos."]
    lines += ["", "## Limitações", ""]
    lines.extend(f"- {limitation}" for limitation in report["limitations"])
    lines += ["", "Revisão humana necessária antes de qualquer conclusão ou ação.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detecta combinações SoD sintéticas em CSVs locais, sem conexão SAP ou rede.")
    parser.add_argument("--assignments", default="data/assignments.csv", help="CSV user_id,role_id (padrão: data/assignments.csv)")
    parser.add_argument("--role-permissions", default="data/role_permissions.csv", help="CSV role_id,permission_id (padrão: data/role_permissions.csv)")
    parser.add_argument("--rules", default="data/rules.csv", help="CSV rule_id,permission_a,permission_b,severity,description (padrão: data/rules.csv)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Formato do relatório (padrão: markdown)")
    parser.add_argument("--output", help="Grava o relatório neste caminho; sem esta opção, imprime no terminal")
    args = parser.parse_args(argv)
    try:
        assignments, role_permissions, rules = load_inputs(args.assignments, args.role_permissions, args.rules)
        report = analyze(assignments, role_permissions, rules)
        rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_markdown(report)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    except (InputError, OSError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
