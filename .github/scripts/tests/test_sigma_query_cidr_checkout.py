"""F1 controls written before repair: checkout labels need independent binding."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from test_sigma_query_cidr_production import (
    fixture, newpins, cli_fixture, run_cli, encoded, digest, SOURCE_AUTHORIZATION_CHECKOUT,
)
from sigma_query_conformance import source_input as source


def changed_authorization(parts, **changes):
    new=dict(parts[-1]); auth=json.loads(new['cidr_authorization_bytes']);auth.update(changes)
    new['cidr_authorization_bytes']=encoded(auth)
    proof=json.loads(new['cidr_proof_bytes']);proof['root_authorization_sha256']=digest(new['cidr_authorization_bytes'])
    new['cidr_proof_bytes']=encoded(proof)
    return (*parts[:-1],new)


def reader(parts, pins=None):
    data,oldpins,v4,v4pins,new=parts
    return source.load_frozen_v5(**data,pins=oldpins,**v4,additive_pins=v4pins,**new,
                                cidr_pins=newpins(new) if pins is None else pins)


class AuthorizationCheckoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.parts=fixture()

    def test_valid_relative_authority_and_absolute_rows_are_distinct_labels(self):
        _,cases,_=reader(self.parts)
        self.assertEqual(len(cases),3020)
        self.assertEqual(newpins(self.parts[-1])['source_authorization_checkout'],'synthetic-checkout')
        self.assertEqual(json.loads(self.parts[-1]['cidr_authorization_bytes'])['source_checkout'],'synthetic-checkout')
        for row in map(json.loads,self.parts[-1]['cidr_delta_bytes'].splitlines()):
            self.assertEqual(row['admission_certificate']['source_checkout'],
                {'path':'/synthetic-checkout','head':'source-head','tree':'source-tree'})

    def test_repin_unrelated_label_keeps_independent_expectations_and_all_rows(self):
        changed=changed_authorization(self.parts,source_checkout='unrelated-checkout')
        original=self.parts[-1];new=changed[-1]
        self.assertEqual(new['cidr_delta_bytes'],original['cidr_delta_bytes'])
        self.assertEqual(newpins(new)['source_authorization_checkout'],SOURCE_AUTHORIZATION_CHECKOUT)
        self.assertEqual(newpins(new)['source_checkout_path'],'/synthetic-checkout')
        self.assertNotEqual(digest(new['cidr_authorization_bytes']),digest(original['cidr_authorization_bytes']))
        self.assertEqual(json.loads(new['cidr_proof_bytes'])['root_authorization_sha256'],digest(new['cidr_authorization_bytes']))
        with self.assertRaises(ValueError):reader(changed)

    def test_missing_empty_wrong_type_or_mismatched_independent_expectation_rejected(self):
        for value in (None, '', False, 7, [], {}, 'unrelated-checkout'):
            pins=newpins(self.parts[-1]);pins['source_authorization_checkout']=value
            with self.subTest(value=value),self.assertRaises(ValueError):reader(self.parts,pins)
        pins=newpins(self.parts[-1]);pins.pop('source_authorization_checkout')
        with self.assertRaises(ValueError):reader(self.parts,pins)

    def test_unrepinned_byte_and_changed_head_tree_remain_rejected(self):
        changed=changed_authorization(self.parts,source_checkout='unrelated-checkout')
        with self.assertRaises(ValueError):reader(changed,newpins(self.parts[-1]))
        for field in ('source_head','source_tree'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                reader(changed_authorization(self.parts,**{field:'unrelated'}))

    def test_real_cli_repin_unrelated_authorization_label_rejected_before_output(self):
        changed=changed_authorization(self.parts,source_checkout='unrelated-checkout')
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();args=cli_fixture(base,changed)
            policy=json.loads((base/'comparison-policy').read_bytes())
            self.assertEqual(policy['cidr_source_pins']['source_authorization_checkout'],SOURCE_AUTHORIZATION_CHECKOUT)
            self.assertEqual(policy['cidr_source_pins']['source_checkout_path'],'/synthetic-checkout')
            result=run_cli(args)
            self.assertNotEqual(result.returncode,0,result.stderr)
            self.assertFalse((base/'out').exists())

    def test_real_cli_missing_or_wrong_typed_expected_label_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();args=cli_fixture(base,self.parts)
            original=json.loads((base/'comparison-policy').read_bytes())
            for value in (None, '', False, 7, [], {}):
                policy=copy.deepcopy(original);policy['cidr_source_pins']['source_authorization_checkout']=value
                (base/'comparison-policy').write_bytes(encoded(policy));result=run_cli(args)
                self.assertNotEqual(result.returncode,0);self.assertFalse((base/'out').exists())
            policy=copy.deepcopy(original);policy['cidr_source_pins'].pop('source_authorization_checkout')
            (base/'comparison-policy').write_bytes(encoded(policy));result=run_cli(args)
            self.assertNotEqual(result.returncode,0);self.assertFalse((base/'out').exists())
