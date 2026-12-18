"""R1 controls: certificate identities need independent expected authority.

Authored before the bounded repair. The two valid-digest substitutions must
fail even though source/view facts are unchanged. Finite contexts cannot become
production admission, and legacy profiles need no new authority context.
"""
import copy
from dataclasses import replace
import unittest
from test_sigma_query_regex import additive_fixture, addpins
from sigma_query_conformance import source_input as source


class RoleContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data, pins, add = additive_fixture()
        _, cases, _ = source.load_frozen_v4(**data, pins=pins, **add, additive_pins=addpins(add))
        cls.case = cases[2923]
        cls.legacy = cases[0]

    def test_substituted_valid_publication_digest_rejected(self):
        case = copy.deepcopy(self.case)
        case.lowering_certificate['publication_sha256'] = 'e' * 64
        with self.assertRaises(ValueError):
            source.validate_public_role(case)

    def test_substituted_valid_line_digest_rejected(self):
        case = copy.deepcopy(self.case)
        case.lowering_certificate['source_record_line_sha256'] = 'f' * 64
        with self.assertRaises(ValueError):
            source.validate_public_role(case)

    def test_authenticated_context_and_missing_or_wrong_context(self):
        source.validate_public_role(self.case)
        context = self.case.public_role_context
        self.assertEqual(context.mode, 'verified-additive-source-v4')
        self.assertEqual(context.publication_sha256, self.case.lowering_certificate['publication_sha256'])
        self.assertEqual(context.source_record_line_sha256, self.case.lowering_certificate['source_record_line_sha256'])
        for bad in (None, {},
                    replace(context, publication_sha256='e' * 64),
                    replace(context, source_record_line_sha256='f' * 64),
                    replace(context, publication_sha256=None),
                    replace(context, mode='unknown')):
            with self.subTest(context=bad), self.assertRaises(ValueError):
                source.validate_public_role(replace(self.case, public_role_context=bad))

    def test_finite_context_explicitly_unadmitted(self):
        finite = replace(self.case, public_role_context=replace(self.case.public_role_context, mode='finite-unadmitted'))
        with self.assertRaises(ValueError):
            source.validate_public_role(finite)
        source.validate_public_role(finite, require_production=False)
        # Relaxing production admission never relaxes independent hash binding.
        changed = copy.deepcopy(finite)
        changed.lowering_certificate['publication_sha256'] = 'e' * 64
        with self.assertRaises(ValueError):
            source.validate_public_role(changed, require_production=False)

    def test_legacy_context_unchanged(self):
        source.validate_public_role(self.legacy)
        self.assertIsNone(self.legacy.public_role_context)
