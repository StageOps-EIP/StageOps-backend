"""Exercise the live API against a disposable integration stack."""

import json
import os
import unittest
import urllib.error
import urllib.request
import uuid


class BusinessFlow(unittest.TestCase):
    def request(self, method, path, expected, *, token=None, payload=None):
        headers = {}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(
            os.environ["STAGEOPS_E2E_URL"].rstrip("/") + "/api" + path,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            response = urllib.request.urlopen(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.status, expected, f"{method} {path}")
            data = response.read()
            return json.loads(data) if data else None

    def test_project_equipment_incident_lifecycle(self):
        admin_session = self.request("POST", "/auth/login", 200, payload={
            "email": os.environ["STAGEOPS_E2E_ADMIN_EMAIL"],
            "password": os.environ["STAGEOPS_E2E_ADMIN_PASSWORD"],
        })
        admin = admin_session["token"]
        self.assertTrue(admin)
        self.assertTrue(admin == admin_session["access_token"], "Legacy token differs")
        self.assertTrue(admin_session["refresh_token"])

        credentials = {
            "email": f"technician-{uuid.uuid4().hex}@example.com",
            "password": f"Test-Technician-42!{uuid.uuid4().hex}",
        }
        technician_session = self.request("POST", "/auth/register", 201, payload=credentials)
        technician = technician_session["access_token"]
        self.assertTrue(technician == technician_session["token"], "Legacy token differs")
        technician_id = self.request("GET", "/auth/me", 200, token=technician)["id"]
        project = self.request("POST", "/projects/", 201, token=admin, payload={
            "name": f"Spectacle {uuid.uuid4().hex}",
            "venue": "Grande salle",
            "start_date": "2026-11-24",
            "end_date": "2026-11-27",
            "modules_config": {"lighting": True, "audio": False, "stage": False},
        })
        project_path = f"/projects/{project['id']}"
        equipment_path = project_path + "/equipment/lighting"
        incident_path = project_path + "/incidents/lighting"
        inactive = self.request(
            "POST", project_path + "/equipment/audio", 403, token=admin,
            payload={"name": "Micro", "kind": "microphone"},
        )
        self.assertEqual(inactive["error"]["code"], "MODULE_INACTIVE")
        self.assertEqual(
            self.request("GET", equipment_path, 403, token=technician)["error"]["code"],
            "FORBIDDEN",
        )
        self.request("PATCH", f"/users/{technician_id}/modules", 200, token=admin,
                     payload={"assigned_modules": ["lumiere"]})

        # A module switched off for the whole theatre blocks writes, not reads.
        self.request("PATCH", "/modules/lumiere/toggle", 200, token=admin)
        blocked = self.request("POST", equipment_path, 403, token=technician,
                               payload={"name": "Lyre bloquée", "kind": "fixed"})
        self.assertEqual(blocked["error"]["code"], "MODULE_INACTIVE")
        self.request("GET", equipment_path, 200, token=technician)
        self.request("PATCH", "/modules/lumiere/toggle", 200, token=admin)

        fixture = {
            "name": "Lyre jardin",
            "kind": "moving-head",
            "available_from": "2026-11-25",
            "available_to": "2026-11-26",
            "dmx_universe": 1,
            "dmx_address": 100,
            "dmx_channels": 16,
        }
        equipment = self.request("POST", equipment_path, 201, token=technician,
                                 payload=fixture)
        equipment_id = equipment["id"]
        self.assertEqual(equipment["status"], "ok")
        conflict = self.request(
            "POST", equipment_path, 409, token=technician,
            payload={**fixture, "name": "Lyre cour", "dmx_address": 110},
        )
        self.assertEqual(conflict["error"]["code"], "DMX_CONFLICT")
        for date, expected_ids in [("2026-11-24", []), ("2026-11-25", [equipment_id])]:
            items = self.request("GET", f"{equipment_path}?date={date}", 200, token=admin)
            self.assertEqual([item["id"] for item in items], expected_ids)

        report = {
            "title": "Projecteur sans réponse",
            "description": "Le projecteur ne répond plus au DMX.",
            "severity": "high",
            "equipment_id": equipment_id,
        }
        self.request("POST", incident_path, 400, token=technician, payload=report)
        incident = self.request("POST", incident_path, 201, token=technician,
                                payload={**report, "date": "2026-11-25"})
        incident_id = incident["id"]
        self.assertEqual(incident["equipment_id"], equipment_id)
        equipment_detail = f"{equipment_path}/{equipment_id}"
        self.assertEqual(
            self.request("GET", equipment_detail, 200, token=admin)["status"], "to-check"
        )
        for date, expected_ids in [("2026-11-25", [incident_id]), ("2026-11-26", [])]:
            items = self.request("GET", f"{incident_path}?date={date}", 200, token=admin)
            self.assertEqual([item["id"] for item in items], expected_ids)

        incident_detail = f"{incident_path}/{incident_id}"
        resolved = self.request("PATCH", incident_detail, 200, token=technician,
                                payload={"status": "resolved"})
        self.assertEqual(resolved["status"], "resolved")
        for field, value in report.items():
            self.assertEqual(resolved[field], value)
        self.assertEqual(resolved["date"], "2026-11-25")
        self.assertTrue(resolved["resolved_at"])
        self.assertEqual(
            self.request("GET", equipment_detail, 200, token=admin)["status"], "ok"
        )

        detached = self.request("PATCH", incident_detail, 200, token=technician,
                                payload={"equipment_id": ""})
        self.assertNotIn("equipment_id", detached)
        self.assertEqual(detached["status"], "resolved")

        # A project is only deleted once its equipment and incidents are gone.
        refused = self.request("DELETE", project_path, 409, token=admin)
        self.assertEqual(refused["error"]["code"], "PROJECT_NOT_EMPTY")
        self.request("DELETE", incident_detail, 204, token=admin)
        self.request("DELETE", project_path, 409, token=admin)
        self.request("DELETE", equipment_detail, 204, token=admin)
        self.request("DELETE", project_path, 204, token=admin)
        self.request("GET", project_path, 404, token=admin)
        self.request("POST", equipment_path, 404, token=admin, payload=fixture)

        renewed = self.request("POST", "/auth/refresh", 200, payload={
            "refresh_token": technician_session["refresh_token"],
        })
        self.assertTrue(
            renewed["refresh_token"] != technician_session["refresh_token"],
            "Refresh token was not rotated",
        )
        self.assertEqual(
            self.request("GET", "/auth/me", 200, token=renewed["access_token"])["id"],
            technician_id,
        )
        self.check_account_lifecycle(admin, technician_id, credentials, renewed["access_token"])
        self.request("POST", "/auth/logout", 204,
                     payload={"refresh_token": renewed["refresh_token"]})
        self.request("GET", "/auth/me", 401, token=renewed["access_token"])

    def check_account_lifecycle(self, admin, technician_id, credentials, technician):
        new_password = f"New-Technician-42!{uuid.uuid4().hex}"
        wrong = self.request("POST", "/auth/change-password", 400, token=technician, payload={
            "current_password": "Wrong-Password-42!", "new_password": new_password,
        })
        self.assertEqual(wrong["error"]["code"], "INVALID_CURRENT_PASSWORD")
        changed = self.request("POST", "/auth/change-password", 200, token=technician, payload={
            "current_password": credentials["password"], "new_password": new_password,
        })
        self.request("GET", "/auth/me", 401, token=technician)
        self.request("GET", "/auth/me", 200, token=changed["access_token"])

        status_path = f"/users/{technician_id}/status"
        self.request("PATCH", status_path, 200, token=admin, payload={"active": False})
        self.request("GET", "/auth/me", 401, token=changed["access_token"])
        login = {"email": credentials["email"], "password": new_password}
        refused = self.request("POST", "/auth/login", 403, payload=login)
        self.assertEqual(refused["error"]["code"], "ACCOUNT_DISABLED")
        self.request("PATCH", status_path, 200, token=admin, payload={"active": True})
        self.request("GET", "/auth/me", 401, token=changed["access_token"])
        self.request("POST", "/auth/login", 200, payload=login)

        admin_id = self.request("GET", "/auth/me", 200, token=admin)["id"]
        last = self.request("PATCH", f"/users/{admin_id}/role", 409, token=admin,
                            payload={"role": "son"})
        self.assertEqual(last["error"]["code"], "LAST_RG")
        own = self.request("PATCH", f"/users/{admin_id}/status", 409, token=admin,
                           payload={"active": False})
        self.assertEqual(own["error"]["code"], "SELF_DEACTIVATION")


if __name__ == "__main__":
    unittest.main(verbosity=2)
