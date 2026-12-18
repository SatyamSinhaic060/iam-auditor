# batch_scan.py
import json
from langgraph.types import Command

from graph import auditor_graph
from tools import discover_high_risk_roles_steampipe


def run_batch_scan():
    print("🚀 [Batch Scanner] Querying Steampipe for non-service IAM roles...")
    roles = discover_high_risk_roles_steampipe()

    if not roles:
        print("No custom IAM roles found.")
        return

    print(f"\nFound {len(roles)} IAM roles (sorted by priority):\n")
    for idx, r in enumerate(roles, 1):
        flags = ", ".join(r["risk_flags"]) if r["risk_flags"] else "No obvious high-risk flags"
        print(f"  [{idx}] [{r['priority']:6}] {r['name']} — {flags}")

    selection = input(
        "\nEnter role numbers to audit (e.g. '1,3'), 'high' for HIGH priority only, or 'all': "
    ).strip().lower()

    if selection == "all":
        targets = roles
    elif selection == "high":
        targets = [r for r in roles if r["priority"] == "HIGH"]
    else:
        indices = [int(x.strip()) - 1 for x in selection.split(",") if x.strip().isdigit()]
        targets = [roles[i] for i in indices if 0 <= i < len(roles)]

    if not targets:
        print("No valid roles selected. Exiting.")
        return

    results_summary = []

    for r in targets:
        role_arn = r["arn"]
        role_name = r["name"]
        print(f"\n{'='*70}\nAUDITING: {role_name} ({role_arn})\n{'='*70}")

        # Unique thread_id per role so SqliteSaver persists each audit separately
        config = {"configurable": {"thread_id": f"batch-{role_name}"}}
        snapshot = auditor_graph.get_state(config)

        if not snapshot.values:
            initial_state = {
                "target_role": role_arn,
                "human_feedback": [],
                "validation_findings": [],
                "validation_attempts": 0,
            }
            auditor_graph.invoke(initial_state, config=config)

        while True:
            snapshot = auditor_graph.get_state(config)
            if not snapshot.next:
                final_status = snapshot.values.get("status")
                risk_score = (snapshot.values.get("analysis_report") or {}).get("risk_score", 0)
                results_summary.append({
                    "role": role_name,
                    "arn": role_arn,
                    "risk_score": risk_score,
                    "status": final_status,
                    "summary": snapshot.values.get("remediation_summary"),
                })
                break

            print("\n--- SUMMARY ---")
            print(snapshot.values.get("remediation_summary"))
            print("\n--- TERRAFORM HCL ---")
            print(snapshot.values.get("terraform_hcl"))

            choice = input(f"Approve {role_name}? (y = export / n = revise / s = skip): ").strip().lower()
            if choice == "s":
                print(f"⏭️  Skipping {role_name} (saved in SQLite for later).")
                break
            elif choice == "y":
                auditor_graph.invoke(Command(resume={"approved": True}), config=config)
            else:
                feedback = input("Enter feedback for the Remediation Agent: ")
                auditor_graph.invoke(
                    Command(resume={"approved": False, "feedback": feedback}),
                    config=config,
                )

    # Sort leaderboard by risk score descending and save report
    results_summary.sort(key=lambda x: x["risk_score"], reverse=True)
    with open("batch_audit_report.json", "w") as f:
        json.dump(results_summary, f, indent=2)

    print("\n✅ Batch scan finished! Leaderboard saved to batch_audit_report.json")
    for item in results_summary:
        print(f"  • {item['role']} — Risk Score: {item['risk_score']}/100 ({item['status']})")


if __name__ == "__main__":
    run_batch_scan()
