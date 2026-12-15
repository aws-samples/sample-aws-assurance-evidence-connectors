"""Offline checks on template.yaml. No AWS access needed; requires PyYAML.

    python3 -m unittest discover -s tests -v
"""

import itertools
import json
import pathlib
import re
import unittest

import yaml

TEMPLATE = pathlib.Path(__file__).resolve().parent.parent / "template.yaml"


class _CfnLoader(yaml.SafeLoader):
    """Reads CloudFormation short-form tags (!Ref, !Sub, ...) as plain dicts."""


def _construct(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    if suffix == "Ref":
        return {"Ref": value}
    if suffix == "GetAtt" and isinstance(value, str):
        return {"Fn::GetAtt": value.split(".", 1)}
    return {"Fn::" + suffix: value}


_CfnLoader.add_multi_constructor("!", _construct)


def load():
    # _CfnLoader is a SafeLoader: it builds only plain YAML types, plus dicts
    # for CloudFormation tags. It never constructs Python objects.
    loader = _CfnLoader(TEMPLATE.read_text())
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


_NO_VALUE = object()


class _Evaluator:
    """Resolves the intrinsics the connector JSON uses, for one parameter set."""

    def __init__(self, template, params):
        self.t = template
        self.params = {k: str(v.get("Default", "")) for k, v in template["Parameters"].items()}
        self.params.update(params)
        self.conditions = {}

    def condition(self, name):
        if name not in self.conditions:
            self.conditions[name] = self.truth(self.t["Conditions"][name])
        return self.conditions[name]

    def truth(self, expr):
        (fn, arg), = expr.items()
        if fn == "Fn::Equals":
            return self.value(arg[0]) == self.value(arg[1])
        if fn == "Fn::Not":
            return not self.truth(arg[0])
        if fn == "Fn::Or":
            return any(self.truth(a) for a in arg)
        if fn == "Fn::And":
            return all(self.truth(a) for a in arg)
        if fn == "Condition":
            return self.condition(arg)
        raise AssertionError(f"unsupported condition function {fn}")

    def value(self, expr):
        if isinstance(expr, str):
            return expr
        if isinstance(expr, list):
            return [v for v in (self.value(e) for e in expr) if v is not _NO_VALUE]
        (fn, arg), = expr.items()
        if fn == "Ref":
            if arg == "AWS::NoValue":
                return _NO_VALUE
            if arg in self.params:
                return self.params[arg]
            return f"arn:aws:secretsmanager:us-west-2:111122223333:secret:{arg}"
        if fn == "Fn::If":
            branch = arg[1] if self.condition(arg[0]) else arg[2]
            return self.value(branch)
        if fn == "Fn::Join":
            return arg[0].join(self.value(arg[1]))
        if fn == "Fn::Split":
            return self.value(arg[1]).split(arg[0])
        if fn == "Fn::Sub":
            return re.sub(r"\$\{([^}]+)\}", lambda m: self.value({"Ref": m.group(1)}), arg)
        raise AssertionError(f"unsupported intrinsic {fn}")


def _parameters_used(template, node, seen=None):
    """Names of the parameters ``node`` depends on, directly or through the
    conditions it names."""
    seen = set() if seen is None else seen
    conditions = template["Conditions"]
    names = set()

    def condition(name):
        if name not in seen:
            seen.add(name)
            walk(conditions[name])

    def walk(n):
        if isinstance(n, list):
            for item in n:
                walk(item)
        elif isinstance(n, dict):
            for key, value in n.items():
                if key == "Ref" and isinstance(value, str):
                    names.add(value)
                elif key == "Fn::Sub":
                    text = value if isinstance(value, str) else value[0]
                    names.update(m.split(".")[0] for m in re.findall(r"\$\{([^}!]+)\}", text))
                    if not isinstance(value, str):
                        walk(value[1])
                elif key == "Fn::If":
                    condition(value[0])
                    walk(value[1:])
                elif key == "Condition" and isinstance(value, str):
                    condition(value)
                else:
                    walk(value)

    walk(node)
    return names & set(template["Parameters"])


class TemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load()
        cls.res = cls.t["Resources"]
        cls.fn = cls.res["PollFunction"]["Properties"]
        cls.env = cls.fn["Environment"]["Variables"]

    def test_one_run_at_a_time(self):
        # The poll state is a read-then-write on one S3 object.
        self.assertEqual(self.fn["ReservedConcurrentExecutions"], 1)

    def test_sweep_interval_has_a_valid_rate_for_every_choice(self):
        hours = self.t["Parameters"]["SweepIntervalHours"]["AllowedValues"]
        rates = self.t["Mappings"]["SweepRate"]
        self.assertEqual(sorted(hours), sorted(rates))
        for h, entry in rates.items():
            unit = "hour" if h == "1" else "hours"
            self.assertEqual(entry["Expression"], f"rate({h} {unit})")
        self.assertEqual(self.t["Parameters"]["SweepIntervalHours"]["Default"], "24")

    def test_sweep_can_be_switched_off(self):
        props = self.res["PollSchedule"]["Properties"]
        self.assertEqual(props["State"], {"Fn::If": ["SweepOn", "ENABLED", "DISABLED"]})
        self.assertEqual(props["Target"]["Input"], '{"mode":"sweep"}')

    def test_timeout_is_lambdas_maximum(self):
        self.assertEqual(self.fn["Timeout"], 900)

    def test_no_state_bucket_is_used(self):
        self.assertNotIn("ASSURANCE_STATE_PREFIX", self.fn["Environment"]["Variables"])
        statements = self.res["PollRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        actions = json.dumps(statements)
        self.assertNotIn("s3:", actions)

    def test_deprecated_parameters_stay_optional(self):
        for name in ("StateBucket", "StatePrefix", "ScheduleRateMinutes"):
            self.assertIn("Default", self.t["Parameters"][name], name)

    def test_kickstart_puts_only_on_the_default_bus(self):
        statements = self.res["PollRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        (put,) = [s for s in statements if s.get("Sid") == "KickstartRequest"]
        self.assertEqual(put["Action"], "events:PutEvents")
        self.assertTrue(put["Resource"]["Fn::Sub"].endswith(":event-bus/default"))

    def test_kickstart_ignores_code_only_changes(self):
        props = self.res["Kickstart"]["Properties"]
        self.assertEqual(props["ServiceToken"], {"Ref": "PollFunction.Alias"})
        self.assertNotIn("CodeUri", json.dumps(props))
        self.assertEqual(sorted(props), sorted(["CommentTrigger", "ControlIds", "Connectors",
                                         "Framework", "FrameworkVersion", "Project",
                                         "ServiceToken"]))

    def test_request_rule_runs_only_requests_for_this_project(self):
        pattern = self.res["RequestRule"]["Properties"]["EventPattern"]
        self.assertEqual(pattern["source"], ["assurance.evidence-import"])
        self.assertEqual(pattern["detail-type"], ["EvidenceImportRequest"])
        self.assertEqual(pattern["detail"]["project"], [{"Ref": "Project"}, {"exists": False}])
        permission = self.res["RequestPermission"]["Properties"]
        self.assertEqual(permission["Principal"], "events.amazonaws.com")
        self.assertEqual(permission["SourceArn"], {"Fn::GetAtt": ["RequestRule", "Arn"]})

    def test_trail_records_only_comment_writes_for_this_environment(self):
        trail = self.res["CommentTrail"]
        self.assertEqual(trail["Condition"], "CreateTrail")
        (selector,) = trail["Properties"]["AdvancedEventSelectors"]
        fields = {f["Field"]: f["Equals"] for f in selector["FieldSelectors"]}
        self.assertEqual(fields, {
            "eventCategory": ["Data"],
            "resources.type": ["AWS::Assurance::Environment"],
            "resources.ARN": [{"Ref": "EnvironmentArn"}],
            "eventName": ["CreateComment", "UpdateComment"],
        })
        self.assertIs(trail["Properties"]["IsMultiRegionTrail"], False)

    def test_comment_log_group_keeps_events_one_day(self):
        self.assertEqual(self.res["CommentLogGroup"]["Properties"]["RetentionInDays"], 1)

    def test_subscription_drops_service_written_comments(self):
        pattern = self.res["CommentSubscription"]["Properties"]["FilterPattern"]["Fn::Sub"]
        self.assertIn("$.userIdentity.invokedBy NOT EXISTS", pattern)
        self.assertIn('$.requestParameters.project = "${Project}"', pattern)
        self.assertIn('$.eventName = "CreateComment"', pattern)
        self.assertIn('$.eventName = "UpdateComment"', pattern)

    def test_only_logs_from_the_comment_group_may_invoke(self):
        permission = self.res["CommentPermission"]
        self.assertEqual(permission["Properties"]["Principal"], "logs.amazonaws.com")
        self.assertEqual(permission["Properties"]["SourceAccount"], {"Ref": "AWS::AccountId"})
        self.assertEqual(permission["Condition"], "HasCommentTrigger")

    def test_trail_bucket_survives_stack_deletion(self):
        # CloudTrail can still deliver while the trail is removed, and a
        # bucket with objects cannot be deleted, so the delete would fail.
        bucket = self.res["CommentTrailBucket"]
        self.assertEqual(bucket["DeletionPolicy"], "Retain")
        self.assertEqual(bucket["UpdateReplacePolicy"], "Retain")

    def test_trail_bucket_is_private_and_tls_only(self):
        bucket = self.res["CommentTrailBucket"]["Properties"]
        self.assertTrue(all(bucket["PublicAccessBlockConfiguration"].values()))
        statements = self.res["CommentTrailBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        (deny,) = [s for s in statements if s["Effect"] == "Deny"]
        self.assertEqual(deny["Condition"], {"Bool": {"aws:SecureTransport": "false"}})

    def test_the_kms_key_encrypts_the_trail_and_its_bucket(self):
        key = "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        trail = self.res["CommentTrail"]["Properties"]
        (rule,) = self.res["CommentTrailBucket"]["Properties"]["BucketEncryption"][
            "ServerSideEncryptionConfiguration"]
        for params, algorithm in (({"KmsKeyArn": key}, "aws:kms"), ({}, "AES256")):
            with self.subTest(params=params):
                ev = _Evaluator(self.t, params)
                kms = ev.value(trail["KMSKeyId"])
                self.assertEqual(kms, key if params else _NO_VALUE)
                cond, with_key, without_key = rule["Fn::If"]
                chosen = with_key if ev.condition(cond) else without_key
                sse = chosen["ServerSideEncryptionByDefault"]
                self.assertEqual(sse["SSEAlgorithm"], algorithm)
                if params:
                    self.assertEqual(ev.value(sse["KMSMasterKeyID"]), key)
                # An S3 Bucket Key changes the encryption context, so the
                # CloudTrail key-policy condition stops matching.
                self.assertNotIn("BucketKeyEnabled", chosen)

    def test_deploys_publish_a_version_behind_the_live_alias(self):
        self.assertEqual(self.fn["AutoPublishAlias"], "live")
        self.assertIs(self.fn["AutoPublishAliasAllProperties"], True)
        target = self.res["PollSchedule"]["Properties"]["Target"]
        self.assertEqual(target["Arn"], {"Ref": "PollFunction.Alias"})

    def test_language_extensions_run_before_the_sam_transform(self):
        # The order matters: Fn::ToJsonString must be resolved to text before
        # the SAM transform hashes the function's properties.
        self.assertEqual(self.t["Transform"],
                         ["AWS::LanguageExtensions", "AWS::Serverless-2016-10-31"])

    def test_a_parameter_change_publishes_a_new_version(self):
        # AutoPublishAlias hashes the function's properties as written, with
        # parameter references unresolved. STACK_PARAMETERS carries the value
        # of every parameter the function depends on, so that changing one
        # changes the hash. A parameter missing here would change $LATEST
        # only, and the live alias would keep the old configuration.
        digest = self.env["STACK_PARAMETERS"]["Fn::ToJsonString"]
        for name, value in digest.items():
            self.assertEqual(value, {"Ref": name})
        properties = dict(self.fn)
        properties["Environment"] = {"Variables": {
            k: v for k, v in self.env.items() if k != "STACK_PARAMETERS"}}
        self.assertEqual(sorted(digest), sorted(_parameters_used(self.t, properties)))

    def test_the_source_links_are_not_in_the_function_environment(self):
        # A list can fill a 4 KB parameter, and the environment is limited to
        # 4 KB in total. The function reads the list from Parameter Store.
        self.assertNotIn("SourceLinks", _parameters_used(self.t, self.fn))

    def test_scheduler_may_invoke_only_the_alias(self):
        statement = self.res["SchedulerRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual([s["Resource"] for s in statement], [{"Ref": "PollFunction.Alias"}])

    def test_scheduler_trust_names_the_schedule_group(self):
        # Scheduler passes the schedule group ARN, not the schedule ARN, as
        # aws:SourceArn. Naming the schedule makes CreateSchedule fail.
        trust = self.res["SchedulerRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
        source_arn = trust["Condition"]["StringEquals"]["aws:SourceArn"]["Fn::Sub"]
        self.assertTrue(source_arn.endswith(":schedule-group/default"), source_arn)
        self.assertEqual(self.res["PollSchedule"]["Properties"]["GroupName"], "default")

    def test_schedule_does_not_retry(self):
        target = self.res["PollSchedule"]["Properties"]["Target"]
        self.assertEqual(target["RetryPolicy"]["MaximumRetryAttempts"], 0)

    def test_handler_environment(self):
        self.assertEqual(self.fn["Handler"], "assurance.awslambda.handler")
        self.assertEqual(self.env["AWS_DATA_PATH"], "/var/task/assurance/aws_models")
        self.assertEqual(self.env["ASSURANCE_FONT_DIR"], "/var/task/fonts")

    def test_secrets_are_created_empty(self):
        secrets = {k: v for k, v in self.res.items() if v["Type"] == "AWS::SecretsManager::Secret"}
        self.assertEqual(len(secrets), 3)
        for name, secret in secrets.items():
            props = secret["Properties"]
            self.assertNotIn("SecretString", props, name)
            self.assertNotIn("GenerateSecretString", props, name)

    def test_function_cannot_create_its_own_log_group(self):
        statements = self.res["PollRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        actions = []
        for s in statements:
            if "Action" in s:
                actions += s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        self.assertNotIn("logs:CreateLogGroup", actions)
        self.assertFalse(any(a.split(":", 1)[1].startswith("Delete") for a in actions), actions)

    def test_connector_json_is_valid_for_every_combination(self):
        switches = {
            "AtlassianSite": ("", "https://example.atlassian.net"),
            "GdriveEnabled": ("false", "true"),
            "TerraformEnabled": ("false", "true"),
        }
        expected_ids = {
            "AtlassianSite": {"jira", "confluence"},
            "GdriveEnabled": {"gdrive"},
            "TerraformEnabled": {"terraform"},
        }
        for combo in itertools.product(*switches.values()):
            params = dict(zip(switches, combo))
            if all(v in ("", "false") for v in combo):
                continue  # refused by the AtLeastOneConnector rule
            params["AtlassianEmail"] = "compliance@example.com"
            rendered = _Evaluator(self.t, params).value(self.env["ASSURANCE_CONNECTORS"])
            connectors = json.loads(rendered)["connectors"]
            want = set().union(*(expected_ids[k] for k, v in params.items()
                                 if k in switches and v not in ("", "false")))
            self.assertEqual(set(connectors), want, params)
            for settings in connectors.values():
                for key in ("token", "key", "client_secret"):
                    if key in settings:
                        self.assertTrue(settings[key].startswith("secretsmanager:arn:"), settings)

    def test_connector_ids_output_matches_connector_json(self):
        params = {"AtlassianSite": "https://example.atlassian.net", "GdriveEnabled": "true"}
        ev = _Evaluator(self.t, params)
        ids = ev.value(self.t["Outputs"]["ConnectorIds"]["Value"]).split(",")
        connectors = json.loads(ev.value(self.env["ASSURANCE_CONNECTORS"]))["connectors"]
        self.assertEqual(sorted(ids), sorted(connectors))

    def test_terraform_connector_defaults_to_hcp_terraform(self):
        ev = _Evaluator(self.t, {"TerraformEnabled": "true"})
        settings = json.loads(ev.value(self.env["ASSURANCE_CONNECTORS"]))["connectors"]["terraform"]
        self.assertEqual(sorted(settings), ["token"])
        self.assertTrue(settings["token"].startswith("secretsmanager:arn:"), settings)
        self.assertIn("terraform", ev.value(self.t["Outputs"]["ConnectorIds"]["Value"]).split(","))

    def test_terraform_host_reaches_the_connector_only_when_set(self):
        ev = _Evaluator(self.t, {"TerraformEnabled": "true", "TerraformHost": "tfe.example.com"})
        settings = json.loads(ev.value(self.env["ASSURANCE_CONNECTORS"]))["connectors"]["terraform"]
        self.assertEqual(settings["host"], "tfe.example.com")

    def test_terraform_host_pattern(self):
        pattern = re.compile(self.t["Parameters"]["TerraformHost"]["AllowedPattern"])
        for ok in ("", "tfe.example.com", "TFE.Example.com", "tfe.example.com:8443"):
            self.assertTrue(pattern.fullmatch(ok), ok)
        for bad in ("https://tfe.example.com", "tfe.example.com/", "tfe", "tfe.example.com/api/v2",
                    'tfe.example.com","x":"y'):
            self.assertIsNone(pattern.fullmatch(bad), bad)

    def test_terraform_host_without_the_connector_is_refused(self):
        rule = self.t["Rules"]["TerraformHostNeedsTerraform"]
        self.assertEqual(rule["RuleCondition"], {"Fn::Not": [{"Fn::Equals": [{"Ref": "TerraformHost"}, ""]}]})
        self.assertEqual(rule["Assertions"][0]["Assert"], {"Fn::Equals": [{"Ref": "TerraformEnabled"}, "true"]})

    def test_every_connector_secret_is_readable_and_nothing_else(self):
        statements = self.res["PollRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        secrets = next(s for s in statements if s.get("Sid") == "ConnectorSecrets")["Resource"]
        granted = {e["Fn::If"][1]["Ref"] for e in secrets}
        created = {k for k, v in self.res.items() if v["Type"] == "AWS::SecretsManager::Secret"}
        self.assertEqual(granted, created)


class SourceLinksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load()
        cls.res = cls.t["Resources"]
        cls.env = cls.res["PollFunction"]["Properties"]["Environment"]["Variables"]

    def test_the_list_is_one_optional_parameter(self):
        p = self.t["Parameters"]["SourceLinks"]
        self.assertEqual((p["Type"], p["Default"]), ("String", ""))
        # Giving links is what turns collection on; there is no second switch.
        self.assertNotIn("SourcesEnabled", self.t["Parameters"])

    def test_the_function_always_knows_its_sources_path(self):
        self.assertEqual(self.env["ASSURANCE_SOURCES_PATH"], {"Fn::Sub": "/${FunctionName}/sources"})

    def test_the_list_is_stored_under_the_path_the_function_reads(self):
        p = self.res["SourceLinksParameter"]
        self.assertNotIn("Condition", p)
        self.assertEqual(p["Type"], "AWS::SSM::Parameter")
        self.assertEqual(p["Properties"]["Type"], "String")
        self.assertEqual(p["Properties"]["Name"], {"Fn::Sub": "/${FunctionName}/sources/links"})

    def test_the_stored_list_has_one_link_per_line(self):
        value = self.res["SourceLinksParameter"]["Properties"]["Value"]
        given = _Evaluator(self.t, {"SourceLinks": "https://a.example/1,https://b.example/2"})
        self.assertEqual(given.value(value), "https://a.example/1\nhttps://b.example/2")

    def test_an_empty_list_is_stored_as_a_comment_line(self):
        # Parameter Store refuses an empty value, and the function ignores
        # lines that start with #.
        value = self.res["SourceLinksParameter"]["Properties"]["Value"]
        stored = _Evaluator(self.t, {}).value(value)
        self.assertTrue(stored.startswith("#"))
        self.assertNotIn("\n", stored)

    def test_role_reads_the_source_links_by_path_only(self):
        statements = self.res["PollRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        (read,) = [s for s in statements if isinstance(s, dict) and s.get("Sid") == "SourceLinksRead"]
        self.assertEqual(read["Action"], "ssm:GetParametersByPath")
        resources = [r["Fn::Sub"] for r in read["Resource"]]
        self.assertTrue(resources[0].endswith(":parameter/${FunctionName}/sources"))
        self.assertTrue(resources[1].endswith(":parameter/${FunctionName}/sources/*"))
        # read-only, and nothing else in Parameter Store
        actions = re.findall(r'"(ssm:[A-Za-z*]+)"', json.dumps(self.res["PollRole"]["Properties"]["Policies"]))
        self.assertEqual(actions, ["ssm:GetParametersByPath"])

    def test_only_a_create_or_update_under_the_path_invokes_the_function(self):
        rule = self.res["SourcesChangeRule"]
        self.assertNotIn("Condition", rule)
        pattern = rule["Properties"]["EventPattern"]
        self.assertEqual(pattern["source"], ["aws.ssm"])
        self.assertEqual(pattern["detail-type"], ["Parameter Store Change"])
        self.assertEqual(pattern["detail"]["name"], [{"prefix": {"Fn::Sub": "/${FunctionName}/sources/"}}])
        # A delete or a label change is not a new list.
        self.assertEqual(pattern["detail"]["operation"], ["Create", "Update"])
        (target,) = rule["Properties"]["Targets"]
        self.assertEqual(target["Arn"], {"Ref": "PollFunction.Alias"})
        perm = self.res["SourcesChangePermission"]["Properties"]
        self.assertEqual(perm["Principal"], "events.amazonaws.com")
        self.assertEqual(perm["SourceArn"], {"Fn::GetAtt": ["SourcesChangeRule", "Arn"]})

    def test_the_first_run_waits_for_the_source_links(self):
        self.assertIn("SourceLinksParameter", self.res["Kickstart"]["DependsOn"])

    def test_the_parameter_name_is_an_output(self):
        out = self.t["Outputs"]["SourceLinksParameterName"]
        self.assertNotIn("Condition", out)
        self.assertEqual(out["Value"], {"Ref": "SourceLinksParameter"})


class CommentModeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load()
        cls.env = cls.t["Resources"]["PollFunction"]["Properties"]["Environment"]["Variables"]

    def test_comment_mode_is_off_by_default(self):
        self.assertEqual(self.t["Parameters"]["CommentTrigger"]["Default"], "none")

    def test_values_of_earlier_releases_are_still_accepted(self):
        # A stack keeps its value on update. Dropping one would fail that update.
        allowed = self.t["Parameters"]["CommentTrigger"]["AllowedValues"]
        for value in ("create-trail", "existing-log-group", "off"):
            self.assertIn(value, allowed)

    def test_what_each_value_turns_on(self):
        # value: (comments read, events delivered, trail created)
        expected = {
            "none": (False, False, False),
            "sweep": (True, False, False),
            "off": (True, False, False),  # the earlier name of sweep
            "existing-log-group": (True, True, False),
            "create-trail": (True, True, True),
        }
        self.assertEqual(sorted(expected), sorted(self.t["Parameters"]["CommentTrigger"]["AllowedValues"]))
        for value, (comments, events, trail) in expected.items():
            ev = _Evaluator(self.t, {"CommentTrigger": value})
            with self.subTest(value=value):
                self.assertEqual(ev.condition("CommentsOn"), comments)
                self.assertEqual(ev.condition("HasCommentTrigger"), events)
                self.assertEqual(ev.condition("CreateTrail"), trail)
                self.assertEqual(ev.value(self.env["ASSURANCE_COMMENTS"]), "on" if comments else "off")

    def test_the_framework_reaches_the_function_only_in_comment_mode(self):
        # Without comment mode the function names no control and starts no
        # assessment, so it is given no framework.
        named = {"Framework": "AWS:CIS-Security-Controls", "FrameworkVersion": "8.1"}
        for name, expected in (("ASSURANCE_FRAMEWORK", "AWS:CIS-Security-Controls"),
                               ("ASSURANCE_FRAMEWORK_VERSION", "8.1")):
            off = _Evaluator(self.t, {"CommentTrigger": "none", **named}).value(self.env[name])
            on = _Evaluator(self.t, {"CommentTrigger": "sweep", **named}).value(self.env[name])
            with self.subTest(name=name):
                self.assertIs(off, _NO_VALUE)
                self.assertEqual(on, expected)

    def test_no_framework_is_assumed(self):
        # A default framework is a guess about the customer's project. One the
        # project does not use, or one the catalog no longer has, fails only
        # at run time. So there is no default, and comment mode must name one.
        params = self.t["Parameters"]
        self.assertEqual(params["Framework"]["Default"], "")
        self.assertEqual(params["FrameworkVersion"]["Default"], "")
        rule = self.t["Rules"]["FrameworkNamedInCommentMode"]
        self.assertEqual(rule["RuleCondition"],
                         {"Fn::Not": [{"Fn::Equals": [{"Ref": "CommentTrigger"}, "none"]}]})
        (assertion,) = rule["Assertions"]
        self.assertEqual(assertion["Assert"], {"Fn::And": [
            {"Fn::Not": [{"Fn::Equals": [{"Ref": "Framework"}, ""]}]},
            {"Fn::Not": [{"Fn::Equals": [{"Ref": "FrameworkVersion"}, ""]}]},
        ]})

    def test_the_trail_and_subscription_need_a_trigger(self):
        res = self.t["Resources"]
        self.assertEqual(res["CommentTrail"]["Condition"], "CreateTrail")
        self.assertEqual(res["CommentSubscription"]["Condition"], "HasCommentTrigger")
        self.assertEqual(res["CommentPermission"]["Condition"], "HasCommentTrigger")


if __name__ == "__main__":
    unittest.main()
