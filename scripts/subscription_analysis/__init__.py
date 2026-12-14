"""
Subscription analysis CLI - runs every ARG scanner against one subscription
without the database/Celery stack and writes a structured markdown report:

    python -m scripts.subscription_analysis --subscription <id-or-name> [--output DIR]

Output layout - three pages per subscription:

    <output>/
      README.md       summary, actions (every finding once), cost, design critique
      findings.md     each finding in detail: evidence, next action, why / when not, cost, references
      appendix.md     estate overview, resource inventory, providers, scanner runs
      backlog.csv     Azure Boards import
      raw/            JSON evidence (inventory, cost, findings)
"""
