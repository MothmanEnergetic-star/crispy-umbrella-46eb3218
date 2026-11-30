import os
from uuid import uuid4

import pytest
from pymongo import MongoClient

from app.tenancy import ScopedRepository, TenantScope


@pytest.fixture
def mongo_collection():
    uri = os.getenv("MONGODB_TEST_URI")
    if not uri:
        pytest.skip("MONGODB_TEST_URI is not configured; CI supplies a MongoDB service")
    client = MongoClient(uri, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    db_name = "app_flame_test_" + uuid4().hex
    collection = client[db_name]["records"]
    try:
        yield collection
    finally:
        client.drop_database(db_name)
        client.close()


def test_real_mongodb_prevents_cross_workspace_reads_and_writes(mongo_collection):
    scope_a = TenantScope("workspace-A", "business-A", "user-A", "owner")
    scope_b = TenantScope("workspace-B", "business-B", "user-B", "owner")
    repo_a = ScopedRepository(mongo_collection, scope_a)
    repo_b = ScopedRepository(mongo_collection, scope_b)

    repo_a.insert_one({"_id": "record-A", "value": "private-A"})
    repo_b.insert_one({"_id": "record-B", "value": "private-B"})

    assert repo_a.find_one({"_id": "record-B"}) is None
    assert repo_b.find_one({"_id": "record-A"}) is None
    repo_a.update_one({"_id": "record-B"}, {"$set": {"value": "tampered"}})
    assert mongo_collection.find_one({"_id": "record-B"})["value"] == "private-B"
    assert repo_a.delete_one({"_id": "record-B"}).deleted_count == 0
    assert mongo_collection.count_documents({}) == 2
