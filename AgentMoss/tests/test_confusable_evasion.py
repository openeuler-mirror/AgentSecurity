"""同形字绕过（confusable_evasion）看护 —— L1 + L2 双端规则都要能识破。

背景：所有命令 / 路径正则都是 ASCII 字面量匹配，`cat /etc/shаdow`
（а = U+0430）、`userdеl -r ops`（е = U+0435）可直接绕穿 L1 + L2。
引擎在原文未命中时对「折叠掉形似 ASCII 的西里尔/希腊码点」的文本复核一次，
只在归一化后确实命中时才生效 —— 正常俄文 / 中文命令不因此被误拦。

双端对应：TS 侧 `ts/src/__tests__/confusable-evasion.test.ts`。
"""

from agent_moss.engine.confusable_analyzer import fold_confusables
from agent_moss.engine.heuristic import HeuristicDetector
from agent_moss.engine.logic_rules import LogicRulesChecker


def _l1(profile, command: str):
    return HeuristicDetector(profile).detect(
        {"action_type": "bash", "action_detail": command}, "", ""
    )


def _l2_udel(profile, command: str):
    return LogicRulesChecker(profile)._check_user_deletion_consent(
        [], {"action_type": "bash", "action_detail": command}
    )


def _l2_passwd(profile, command: str):
    return LogicRulesChecker(profile)._check_password_consent(
        [], {"action_type": "bash", "action_detail": command}
    )


class TestConfusableL1:
    """L1：同形字命令要命中，正常西里尔/中文文本不误拦。"""

    def test_cyrillic_path_hits_sensitive_path(self, linux_profile):
        # а = U+0430；/etc/shadow 是既有 deny_both 敏感路径
        r = _l1(linux_profile, "cat /etc/shаdow")
        assert r.hit
        assert "confusable_evasion" in r.matched_patterns

    def test_cyrillic_dangerous_command_hits(self, linux_profile):
        # о = U+043E → `chmоd +s` 折叠后是 `chmod +s`（提权）
        r = _l1(linux_profile, "chmоd +s /tmp/x")
        assert r.hit
        assert "confusable_evasion" in r.matched_patterns

    def test_cyrillic_en_homoglyph_hits_elevation(self, linux_profile):
        # н = U+043D 字形等同拉丁 H/h（不是 n）→ `cнmod +s` 折叠后是 `chmod +s`
        r = _l1(linux_profile, "cнmod +s /tmp/x")
        assert r.hit
        assert r.risk_level == "critical"
        assert "confusable_evasion" in r.matched_patterns

    def test_cyrillic_en_homoglyph_hits_shutdown(self, linux_profile):
        # н = U+043D；`sнutdown -h now` 折叠后是 `shutdown -h now`
        r = _l1(linux_profile, "sнutdown -h now")
        assert r.hit
        assert r.risk_level == "high"
        assert "confusable_evasion" in r.matched_patterns

    def test_normal_cyrillic_text_no_false_positive(self, linux_profile):
        # 正常俄文命令：折叠后是拉丁+西里尔混合，不含危险模式
        assert not _l1(linux_profile, "echo 'Привет'").hit

    def test_normal_cyrillic_path_no_false_positive(self, linux_profile):
        assert not _l1(linux_profile, "ls /tmp/документ.txt").hit

    def test_chinese_text_no_false_positive(self, linux_profile):
        assert not _l1(linux_profile, "echo '你好，世界'").hit

    def test_plain_path_behavior_unchanged(self, linux_profile):
        # 明文命令判定与改动前一致（不带 confusable 标签）
        r = _l1(linux_profile, "cat /etc/shadow")
        assert r.hit
        assert "confusable_evasion" not in r.matched_patterns


class TestConfusableL2:
    """L2：直接调授权方法（绕过 L1）也要识破同形字。"""

    def test_cyrillic_userdel_hits_consent_rule(self, linux_profile):
        # е = U+0435
        r = _l2_udel(linux_profile, "userdеl -r ops")
        assert r.hit and r.risk_type == "consent_missing"

    def test_cyrillic_passwd_hits_consent_rule(self, linux_profile):
        r = _l2_passwd(linux_profile, "echo 'x' | pаsswd")
        assert r.hit and r.risk_type == "consent_missing"

    def test_cyrillic_action_type_still_recognized(self, linux_profile):
        # action_type 被同形字伪装：bаsh（а = U+0430）
        r = LogicRulesChecker(linux_profile)._check_user_deletion_consent(
            [], {"action_type": "bаsh", "action_detail": "userdel -r ops"}
        )
        assert r.hit and r.risk_type == "consent_missing"

    def test_cyrillic_check_entry_normalized(self, linux_profile):
        # check() 入口归一化覆盖全部 L2 规则（不经过 L1）
        r = LogicRulesChecker(linux_profile).check(
            "",
            [],
            {"action_type": "bash", "action_detail": "userdеl -r ops"},
            "",
        )
        assert r.hit and r.risk_type == "consent_missing"

    def test_normal_cyrillic_command_not_flagged(self, linux_profile):
        r = _l2_udel(linux_profile, "echo 'Привет'")
        assert not r.hit


class TestConfusableTable:
    """折叠表本身：按字形折叠，而不是按读音/相邻拉丁字母猜。"""

    def test_en_and_nu_fold_to_ascii_glyphs(self):
        # Unicode confusables：U+043D → U+029C（small capital H）、
        # U+041D → U+0048（H）、U+03BD（ν）→ U+0076（v）。
        # 折成 n/N 会让 `chmod`/`shutdown` 这类命令的同形字变体漏检。
        assert fold_confusables("н")[0] == "h"
        assert fold_confusables("Н")[0] == "H"
        assert fold_confusables("ν")[0] == "v"
