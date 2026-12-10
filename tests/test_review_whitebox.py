"""Tests for review-whitebox route_inventory.py across supported frameworks."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "appsec" / "review-whitebox" / "scripts" / "route_inventory.py"

FIXTURES = {
    "dj/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path(\"accounts/<int:pk>/\", views.AccountDetail.as_view()),\n    path(\"reports/\", views.reports),\n]\n",
    "dj/views.py": "class AccountDetail(LoginRequiredMixin, View):\n    pass\n\ndef reports(request):\n    pass\n",
    "go/main.go": "func routes(r *gin.Engine, mux *http.ServeMux) {\n\tr.GET(\"/api/items/:id\", getItem)\n\tr.POST(\"/api/items\", AuthMiddleware(), createItem)\n\tmux.HandleFunc(\"DELETE /api/items/{id}\", requireAuth(deleteItem))\n}\n",
    "java/OrderController.java": "@RestController\n@RequestMapping(\"/api/orders\")\npublic class OrderController {\n    @GetMapping(\"/{id}\")\n    public Order get(@PathVariable Long id) { return repo.findById(id); }\n\n    @PreAuthorize(\"hasRole('ADMIN')\")\n    @DeleteMapping(value = \"/{id}\")\n    public void delete(@PathVariable Long id) { }\n\n    @RequestMapping(path = \"/bulk\", method = RequestMethod.POST)\n    public void bulk() { }\n}\n",
    "js/routes.js": "const router = express.Router();\nrouter.get('/api/users/:id', async (req, res) => { res.json(await User.findById(req.params.id)); });\nrouter.post('/api/users/:id/role', requireAuth, isAdmin, setRole);\napp.delete(\"/api/files/:fileId\", deleteFile);\nconsole.log(\"/api/not-a-route\");\n",
    "py/app.py": "from flask import Flask\nfrom flask_login import login_required\nfrom fastapi import APIRouter, Depends\napp = Flask(__name__)\nrouter = APIRouter()\n\n@app.route(\"/invoices/<int:invoice_id>\", methods=[\"GET\", \"DELETE\"])\ndef get_invoice(invoice_id):\n    return db.get(invoice_id)\n\n@app.post(\"/profile\")\n@login_required\ndef update_profile():\n    pass\n\n@router.get(\"/orders/{order_id}\")\nasync def read_order(order_id: int,\n                     user: User = Depends(get_current_user)):\n    return {}\n\n@router.post(\"/export\")\nasync def export():\n    return {}\n"
}

# (method, path) -> (priority, auth marker expected or None)
EXPECTED = {
    ("GET", "/invoices/<int:invoice_id>"): ("high", None),
    ("DELETE", "/invoices/<int:invoice_id>"): ("high", None),
    ("POST", "/profile"): ("low", "login_required"),
    ("GET", "/orders/{order_id}"): ("low", "Depends(get_current_user"),
    ("POST", "/export"): ("medium", None),
    ("ANY", "/accounts/<int:pk>/"): ("low", "LoginRequiredMixin"),
    ("ANY", "/reports/"): ("medium", None),
    ("GET", "/api/users/:id"): ("high", None),
    ("POST", "/api/users/:id/role"): ("low", "requireAuth"),
    ("DELETE", "/api/files/:fileId"): ("high", None),
    ("GET", "/api/orders/{id}"): ("high", None),
    ("DELETE", "/api/orders/{id}"): ("low", "PreAuthorize"),
    ("POST", "/api/orders/bulk"): ("low", "PreAuthorize"),
    ("GET", "/api/items/:id"): ("high", None),
    ("POST", "/api/items"): ("low", "AuthMiddleware"),
    ("DELETE", "/api/items/{id}"): ("low", "requireAuth"),
}


class RouteInventoryTests(unittest.TestCase):
    def test_frameworks_and_priorities(self):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in FIXTURES.items():
                path = Path(tmp) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            out = subprocess.run([sys.executable, str(SCRIPT), tmp, "--format", "json"],
                                 capture_output=True, text=True, check=True).stdout
        routes = {(r["method"], r["path"]): r for r in json.loads(out)}
        self.assertEqual(set(routes), set(EXPECTED))
        for key, (priority, marker) in EXPECTED.items():
            self.assertEqual(routes[key]["priority"], priority, key)
            if marker:
                self.assertIn(marker, routes[key]["auth_markers"], key)


if __name__ == "__main__":
    unittest.main()
