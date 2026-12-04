"""Incident invalidation reaches only the action's audience and administrators."""

import json
from types import SimpleNamespace
import unittest

from backend.live.realtime import MonitorHub, PostgresMonitor


class ResponseMonitorTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_response_and_public_intelligence(self):
        hub = MonitorHub()
        monitor = PostgresMonitor(
            SimpleNamespace(url=SimpleNamespace(translate_connect_args=lambda **kw: {})),
            hub, {"sensor"}, None,
        )
        _, owner = hub.subscribe("owner")
        _, former = hub.subscribe("former")
        _, observer = hub.subscribe("observer")
        _, admin = hub.subscribe("admin", True)

        notice = monitor.parse(json.dumps({
            "sensores": ["sensor"], "dominios": ["respuesta_incidentes"],
            "destinatarios": ["owner", "former"], "incluir_administradores": True,
        }))
        monitor.dispatch(notice)
        await self._drain()
        for audience in (owner, former, admin):
            entry = audience.get_nowait()
            self.assertEqual(entry["dominios"], ["respuesta_incidentes"])
            self.assertNotIn("destinatarios", entry)
        self.assertTrue(observer.empty())

        monitor.dispatch(monitor.parse(json.dumps({
            "sensores": ["sensor"], "dominios": ["respuesta_incidentes", "incidentes", "iocs"],
        })))
        await self._drain()
        self.assertEqual(observer.get_nowait()["dominios"], ["iocs", "incidentes"])
        self.assertEqual(admin.get_nowait()["dominios"], ["incidentes", "iocs", "respuesta_incidentes"])

    @staticmethod
    async def _drain():
        import asyncio

        await asyncio.sleep(0)
