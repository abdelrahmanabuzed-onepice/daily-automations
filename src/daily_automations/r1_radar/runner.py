"""Opportunity radar CLI; proposals remain drafts for manual review."""
from daily_automations.core.pipeline import cli_config, write_reports
from daily_automations.core.storage import StateStore
from daily_automations.r1_radar.matcher import score_and_match_leads
from daily_automations.r1_radar.scrapers import collect_opportunities_report


def main(argv=None):
    args, config = cli_config(argv, 'Morning opportunity radar')
    collected = collect_opportunities_report(no_network=args.no_network)
    leads = score_and_match_leads(collected['leads'], workspace_root=config.workspace_root)
    with StateStore(config.db_path) as store:
        new_count = sum(store.upsert_lead(lead) for lead in leads)
        complete = all(source['status'] == 'ok' for source in collected['sources'].values())
        payload = {'status': 'ok' if leads and complete else 'degraded', 'leads': leads, 'new_leads_count': new_count,
                   'sources': collected['sources'],
                   'note': 'Drafts require review; no applications are submitted. Empty listings may indicate offline, blocked, or changed source pages.'}
        payload = write_reports('r1', payload, config, args)
        store.record_run('r1', payload['status'], {'leads_count': len(leads), 'new_leads_count': new_count, 'delivery': payload['delivery']})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
