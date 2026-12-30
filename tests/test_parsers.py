import unittest

from beaconhunt.generate import generate, render_csv, render_jsonl, \
    render_zeek
from beaconhunt.parsers import ParseError, parse, parse_timestamp


class TestTimestamp(unittest.TestCase):
    def test_epoch_number(self):
        self.assertEqual(parse_timestamp(1767225600), 1767225600.0)
        self.assertEqual(parse_timestamp("1767225600.5"), 1767225600.5)

    def test_iso8601_zulu(self):
        self.assertEqual(parse_timestamp("2026-01-01T00:00:00Z"),
                         1767225600.0)

    def test_iso8601_offset_and_space(self):
        self.assertEqual(
            parse_timestamp("2026-01-01 02:00:00+02:00"),
            1767225600.0)

    def test_garbage_raises(self):
        with self.assertRaises(ValueError):
            parse_timestamp("not a time")


class TestCsv(unittest.TestCase):
    def test_basic_csv(self):
        text = ("timestamp,src,dst,port,bytes\n"
                "1767225600,10.0.0.1,1.2.3.4,443,512\n"
                "1767225660,10.0.0.1,1.2.3.4,443,520\n")
        records, skipped, fmt = parse(text)
        self.assertEqual(fmt, "csv")
        self.assertEqual(skipped, 0)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].dst, "1.2.3.4")
        self.assertEqual(records[0].port, 443)
        self.assertEqual(records[0].bytes, 512)

    def test_alias_columns_and_split_bytes(self):
        text = ("ts,src_ip,dst_ip,dst_port,orig_bytes,resp_bytes\n"
                "1767225600,10.0.0.1,1.2.3.4,8443,100,400\n")
        records, _, _ = parse(text)
        self.assertEqual(records[0].port, 8443)
        self.assertEqual(records[0].bytes, 500)

    def test_malformed_rows_skipped_and_counted(self):
        text = ("timestamp,src,dst,port,bytes\n"
                "bogus,10.0.0.1,1.2.3.4,443,512\n"
                "1767225600,10.0.0.1,1.2.3.4,443,512\n")
        records, skipped, _ = parse(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(skipped, 1)

    def test_missing_column_is_error(self):
        with self.assertRaises(ParseError):
            parse("timestamp,src,port\n1767225600,10.0.0.1,443\n")

    def test_records_sorted_by_timestamp(self):
        text = ("timestamp,src,dst,port,bytes\n"
                "1767225660,10.0.0.1,1.2.3.4,443,1\n"
                "1767225600,10.0.0.1,1.2.3.4,443,1\n")
        records, _, _ = parse(text)
        self.assertLess(records[0].timestamp, records[1].timestamp)


class TestJsonl(unittest.TestCase):
    def test_basic_jsonl(self):
        text = ('{"timestamp": 1767225600, "src": "10.0.0.1", '
                '"dst": "1.2.3.4", "port": 443, "bytes": 512}\n')
        records, skipped, fmt = parse(text)
        self.assertEqual(fmt, "jsonl")
        self.assertEqual(records[0].bytes, 512)

    def test_bad_json_lines_skipped(self):
        text = ('not json\n'
                '{"ts": 1767225600, "src_ip": "10.0.0.1", '
                '"dst_ip": "1.2.3.4", "dport": 53, "bytes": 96}\n')
        records, skipped, _ = parse(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(skipped, 1)
        self.assertEqual(records[0].port, 53)

    def test_unknown_fields_error(self):
        with self.assertRaises(ParseError):
            parse('{"foo": 1, "bar": 2}\n')


class TestZeek(unittest.TestCase):
    def test_generated_zeek_roundtrip(self):
        records, _ = generate("fixed", seed=3, hours=1)
        parsed, skipped, fmt = parse(render_zeek(records))
        self.assertEqual(fmt, "zeek")
        self.assertEqual(skipped, 0)
        self.assertEqual(len(parsed), len(records))
        self.assertEqual(parsed[0].dst, records[0].dst)
        self.assertEqual(parsed[0].port, records[0].port)
        # orig+resp split reconstructs the total
        self.assertEqual(parsed[0].bytes, records[0].bytes)

    def test_zeek_unset_fields(self):
        text = ("#separator \\x09\n"
                "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\t"
                "orig_bytes\tresp_bytes\n"
                "1767225600.0\t10.0.0.1\t1.2.3.4\t443\t-\t-\n")
        records, _, fmt = parse(text)
        self.assertEqual(fmt, "zeek")
        self.assertEqual(records[0].bytes, 0)


class TestParseDispatch(unittest.TestCase):
    def test_empty_input_error(self):
        with self.assertRaises(ParseError):
            parse("   \n")

    def test_no_usable_records_error(self):
        with self.assertRaises(ParseError):
            parse("timestamp,src,dst\nbogus,,\n")

    def test_unknown_format_error(self):
        with self.assertRaises(ParseError):
            parse("timestamp,src,dst\n1,a,b\n", fmt="yaml")

    def test_generated_csv_and_jsonl_roundtrip(self):
        records, _ = generate("mixed", seed=5, hours=1)
        for renderer, fmt in ((render_csv, "csv"),
                              (render_jsonl, "jsonl")):
            parsed, skipped, used = parse(renderer(records))
            self.assertEqual(used, fmt)
            self.assertEqual(skipped, 0)
            self.assertEqual(len(parsed), len(records))


if __name__ == "__main__":
    unittest.main()
