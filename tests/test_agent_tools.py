import unittest

from agent.tools import verify_buffer_copy


class BufferCopyTests(unittest.TestCase):

    def test_safe_snprintf(self):
        function_data = {
            "code_context": """
void save_name(const char *name) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s", name);
}
"""
        }

        finding = {"line": 3}

        result = verify_buffer_copy(function_data, finding)

        self.assertEqual(
            result["status"],
            "safe_for_buffer_overflow"
        )

    def test_unsafe_strcpy(self):
        function_data = {
            "code_context": """
void save_name(const char *name) {
    char buf[16];
    strcpy(buf, name);
}
"""
        }

        finding = {"line": 3}

        result = verify_buffer_copy(function_data, finding)

        self.assertEqual(
            result["status"],
            "potentially_unsafe"
        )


if __name__ == "__main__":
    unittest.main()