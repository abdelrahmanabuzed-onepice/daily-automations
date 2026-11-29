from daily_automations.r1_radar import scrapers


def test_blocked_source_is_reported_without_discarding_successful_results(monkeypatch):
    def fake_page(url, **kwargs):
        if 'mostaql' in url:
            return {'status': 'ok', 'http_status': 200,
                    'html': '<h2><a href="/project/123">Python automation</a></h2>'}
        return {'status': 'blocked', 'http_status': 403, 'html': ''}

    monkeypatch.setattr(scrapers, 'fetch_page', fake_page)
    result = scrapers.collect_opportunities_report()
    assert len(result['leads']) == 1
    assert result['sources']['mostaql']['status'] == 'ok'
    assert result['sources']['wuzzuf'] == {'status': 'blocked', 'http_status': 403, 'listing_count': 0}


def test_successful_response_with_changed_markup_is_not_reported_as_success(monkeypatch):
    monkeypatch.setattr(scrapers, 'fetch_page', lambda *a, **kw: {'status': 'ok', 'http_status': 200, 'html': '<h1>Access check</h1>'})
    result = scrapers.collect_opportunities_report()
    assert result['leads'] == []
    assert all(source['status'] == 'empty_or_changed' for source in result['sources'].values())
