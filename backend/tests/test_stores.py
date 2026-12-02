import unittest
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import app.models as models
from app.database import get_db
from app.stores import require_store_owner, router


class StoreEndpointsTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        models.Base.metadata.create_all(self.engine)
        with Session(self.engine) as db:
            owner = models.Owner(
                name="Owner",
                email="owner@example.com",
                password_hash="unused",
            )
            other_owner = models.Owner(
                name="Other Owner",
                email="other@example.com",
                password_hash="unused",
            )
            db.add_all([owner, other_owner])
            db.commit()
            self.owner_id = owner.id
            self.other_owner_id = other_owner.id

        self.app = FastAPI()
        self.app.include_router(router)

        def override_get_db():
            with Session(self.engine) as db:
                yield db

        self.app.dependency_overrides[get_db] = override_get_db
        self.app.dependency_overrides[require_store_owner] = lambda: models.Owner(
            id=self.owner_id,
            name="Owner",
            email="owner@example.com",
            password_hash="unused",
        )
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()
        self.engine.dispose()

    def test_create_and_list_only_current_owners_stores(self):
        response = self.client.post("/stores", json={"name": "Main shop"})
        self.assertEqual(response.status_code, 201)
        created = response.json()
        self.assertEqual(created["name"], "Main shop")
        uuid.UUID(created["id"])

        with Session(self.engine) as db:
            db.add(
                models.Store(owner_id=self.other_owner_id, name="Private shop")
            )
            db.commit()

        response = self.client.get("/stores")
        self.assertEqual(response.status_code, 200)
        self.assertEqual([store["name"] for store in response.json()], ["Main shop"])

    def test_update_and_delete_owned_store(self):
        with Session(self.engine) as db:
            store = models.Store(owner_id=self.owner_id, name="Old name")
            db.add(store)
            db.commit()
            store_id = store.id

        response = self.client.patch(
            f"/stores/{store_id}", json={"name": "New name"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "New name")

        response = self.client.delete(f"/stores/{store_id}")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.content, b"")

    def test_cannot_update_or_delete_another_owners_store(self):
        with Session(self.engine) as db:
            store = models.Store(owner_id=self.other_owner_id, name="Private shop")
            db.add(store)
            db.commit()
            store_id = store.id

        self.assertEqual(
            self.client.patch(
                f"/stores/{store_id}", json={"name": "Taken over"}
            ).status_code,
            404,
        )
        self.assertEqual(self.client.delete(f"/stores/{store_id}").status_code, 404)

    def test_store_routes_return_requested_unauthorized_body(self):
        self.app.dependency_overrides.pop(require_store_owner)

        response = self.client.get("/stores")

        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {
                "error": "UNAUTHORIZED",
                "message": "Authentication required",
            },
        )

    def test_store_name_must_not_be_blank(self):
        response = self.client.post("/stores", json={"name": "   "})

        self.assertEqual(response.status_code, 422)
