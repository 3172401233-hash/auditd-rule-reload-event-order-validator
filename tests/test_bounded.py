import unittest

from auditd_rule_reload_event_order_validator.bounded import BoundedDict, BoundedQueue
from auditd_rule_reload_event_order_validator.errors import CapacityExceededError


class BoundedContainerTests(unittest.TestCase):
    def test_dictionary_enforces_entry_limit(self) -> None:
        container = BoundedDict("test-map", max_entries=2, max_bytes=10_000)
        container.put("a", {"value": 1})
        container.put("b", {"value": 2})

        with self.assertRaises(CapacityExceededError):
            container.put("c", {"value": 3})

        self.assertEqual(len(container), 2)
        self.assertEqual(container.rejected, 1)
        metrics = container.metrics()
        self.assertEqual(metrics["peak_entries"], 2)
        self.assertLessEqual(metrics["peak_bytes"], metrics["max_bytes"])

    def test_dictionary_enforces_real_byte_limit(self) -> None:
        container = BoundedDict("byte-map", max_entries=100, max_bytes=32)
        with self.assertRaises(CapacityExceededError):
            container.put("large", "x" * 128)
        self.assertEqual(len(container), 0)
        self.assertEqual(container.rejected, 1)

    def test_queue_enforces_item_and_byte_limits(self) -> None:
        queue = BoundedQueue("test-queue", max_items=2, max_bytes=10_000)
        queue.offer({"id": 1})
        queue.offer({"id": 2})

        with self.assertRaises(CapacityExceededError):
            queue.offer({"id": 3})

        self.assertEqual(queue.poll()["id"], 1)
        self.assertEqual(len(queue), 1)
        queue.offer({"id": 3})
        self.assertEqual([item["id"] for item in queue.drain()], [2, 3])

        byte_queue = BoundedQueue("byte-queue", max_items=10, max_bytes=24)
        with self.assertRaises(CapacityExceededError):
            byte_queue.offer({"payload": "y" * 100})


if __name__ == "__main__":
    unittest.main()
