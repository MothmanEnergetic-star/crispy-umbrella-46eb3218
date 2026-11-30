import pytest
from app.tenancy import ScopedRepository, TenantScope


class FakeCollection:
    def __init__(self):
        self.last_filter = None
        self.last_document = None
        self.last_update = None

    def find(self, query, **kwargs):
        self.last_filter = query
        return []

    def find_one(self, query, **kwargs):
        self.last_filter = query
        return None

    def insert_one(self, document):
        self.last_document = document
        return True

    def update_one(self, query, update, **kwargs):
        self.last_filter, self.last_update = query, update
        return True

    def delete_one(self, query, **kwargs):
        self.last_filter = query
        return True


@pytest.fixture
def scope():
    return TenantScope("ws-A", "biz-A", "user-1", "owner")


def test_find_always_injects_tenant_scope(scope):
    collection = FakeCollection()
    ScopedRepository(collection, scope).find({"status": "active"})
    assert collection.last_filter["$and"][1] == {
        "workspace_id": "ws-A", "business_id": "biz-A"
    }


def test_caller_cannot_override_scope_on_insert(scope):
    collection = FakeCollection()
    repo = ScopedRepository(collection, scope)
    with pytest.raises(ValueError):
        repo.insert_one({"workspace_id": "ws-B", "business_id": "biz-A"})


def test_insert_adds_server_scope_and_actor(scope):
    collection = FakeCollection()
    ScopedRepository(collection, scope).insert_one({"name": "test"})
    assert collection.last_document["workspace_id"] == "ws-A"
    assert collection.last_document["business_id"] == "biz-A"
    assert collection.last_document["created_by"] == "user-1"


def test_tenant_ownership_is_immutable(scope):
    collection = FakeCollection()
    repo = ScopedRepository(collection, scope)
    with pytest.raises(ValueError):
        repo.update_one({"_id": "x"}, {"$set": {"workspace_id": "ws-B"}})


def test_update_filter_is_scoped_even_with_untrusted_query(scope):
    collection = FakeCollection()
    ScopedRepository(collection, scope).update_one({"workspace_id": "ws-B"}, {"$set": {"name": "x"}})
    assert collection.last_filter["$and"][1]["workspace_id"] == "ws-A"
