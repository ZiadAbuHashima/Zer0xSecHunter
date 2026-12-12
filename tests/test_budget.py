import pytest

from zer0x.interfaces import Budget, BudgetExhausted
from zer0x.state import Budgets, CrawlPhase


def test_two_pass_caps_are_separate():
    budget = Budget(Budgets(shallow_pages_per_host=2, deep_pages_per_host=3))
    budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    with pytest.raises(BudgetExhausted):
        budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    # the deep pass has its own allowance
    for _ in range(3):
        budget.take_page("a.example.com", CrawlPhase.DEEP)
    with pytest.raises(BudgetExhausted):
        budget.take_page("a.example.com", CrawlPhase.DEEP)
    assert budget.pages_used("a.example.com") == 5


def test_host_cap():
    budget = Budget(Budgets(max_hosts_crawl=1))
    budget.take_host()
    with pytest.raises(BudgetExhausted):
        budget.take_host()


def test_defaults_are_the_measured_ones():
    b = Budgets()
    assert (b.rps_per_host, b.global_rps, b.global_concurrency) == (10.0, 50.0, 50)
    assert (b.shallow_pages_per_host, b.deep_pages_per_host) == (0, 0)  # no page cap
    assert b.max_hosts_crawl == 200
