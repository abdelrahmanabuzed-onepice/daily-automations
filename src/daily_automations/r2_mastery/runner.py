"""Evening mastery CLI; selecting a drill never marks it completed."""
from daily_automations.core.pipeline import cli_config, write_reports
from daily_automations.core.storage import StateStore
from daily_automations.r2_mastery.host_posture import collect_host_posture
from daily_automations.r2_mastery.kata_engine import compute_github_streak, fetch_nvd_cve_brief, select_daily_kata
from daily_automations.r2_mastery.repo_pulse import run_repo_pulse


def main(argv=None):
    args, config = cli_config(argv, 'Evening technical mastery and repository pulse')
    pulse = run_repo_pulse(config.workspace_root, skip_tests=args.skip_tests)
    posture = collect_host_posture(config.workspace_root)
    cve = fetch_nvd_cve_brief(no_network=args.no_network)
    with StateStore(config.db_path) as store:
        kata = select_daily_kata(config.workspace_root, store=store, no_network=args.no_network)
        # Reuse the pending drill for this date; confirmations target this exact row.
        kata['drill_id'] = store.ensure_daily_drill(kata)
        payload = {'status': 'degraded' if pulse['failed_tests'] or cve.get('status') == 'unavailable' else 'ok',
                   'repo_pulse': pulse, 'host_posture': posture, 'kata': kata, 'cve': cve,
                   'streak': store.get_streak_stats(), 'git_streak': compute_github_streak(config.workspace_root),
                   'repo_summary': f"{pulse['total_repos']} repositories; {pulse['failed_tests']} failing test gates.",
                   'host_summary': 'Disk and security snapshot collected; unavailable fields require manual review.'}
        payload = write_reports('r2', payload, config, args)
        store.record_run('r2', payload['status'], {'total_repos': pulse['total_repos'], 'failed_tests': pulse['failed_tests'], 'delivery': payload['delivery']})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
