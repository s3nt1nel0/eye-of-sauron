"""MITRE CWE / CAPEC detail text keeps its layout as p / code / ul blocks (app.mitre_details)."""

import json

from defusedxml import ElementTree as ET

from app import mitre_details as md

NS = 'xmlns="http://capec.mitre.org/capec-3" xmlns:xhtml="http://www.w3.org/1999/xhtml"'
CWE_NS = 'xmlns="http://cwe.mitre.org/cwe-7" xmlns:xhtml="http://www.w3.org/1999/xhtml"'

CAPEC = f"""<Attack_Pattern {NS} ID="43" Name="Multiple layers">
  <Extended_Description>Plain words only.</Extended_Description>
  <Execution_Flow>
    <Attack_Step><Step>1</Step><Phase>Explore</Phase>
      <Description>[Find inputs] The attacker looks for inputs.</Description></Attack_Step>
    <Attack_Step><Step>2</Step><Phase>Exploit</Phase><Description>No title here.</Description></Attack_Step>
  </Execution_Flow>
  <Mitigations>
    <Mitigation>Validate input.</Mitigation>
    <Mitigation><xhtml:p>Use one of:</xhtml:p><xhtml:ul><xhtml:li>an allow list</xhtml:li><xhtml:li><xhtml:i>canonical</xhtml:i> forms</xhtml:li></xhtml:ul></Mitigation>
  </Mitigations>
  <Example_Instances>
    <Example>
      <xhtml:p>The backslash is a good example.</xhtml:p>
      <xhtml:div style="margin-left:1em;" class="informative">Original String: C:\\\\winnt<xhtml:br/>
         <xhtml:br/>&lt;parsing layer&gt;<xhtml:br/>
         <xhtml:br/>Final String: C:\\winnt</xhtml:div>
      <xhtml:p>Each layer removes one.</xhtml:p>
    </Example>
    <Example>Just a sentence.</Example>
  </Example_Instances>
</Attack_Pattern>"""

CWE = f"""<Weakness {CWE_NS} ID="79" Name="XSS">
  <Extended_Description><xhtml:p>First.</xhtml:p><xhtml:p>Second <xhtml:b>bold</xhtml:b> part.</xhtml:p></Extended_Description>
  <Potential_Mitigations>
    <Mitigation><Phase>Implementation</Phase><Description><xhtml:p>Encode output:</xhtml:p>
      <xhtml:div style="margin-left:1em;">htmlEncode(x)</xhtml:div></Description></Mitigation>
  </Potential_Mitigations>
  <Demonstrative_Examples>
    <Demonstrative_Example>
      <Title_Text>Reflected</Title_Text>
      <Intro_Text>The code echoes a parameter.</Intro_Text>
      <Example_Code Nature="Bad" Language="PHP">
        <xhtml:div>if (x) {{<xhtml:div style="margin-left:1em;">echo $u;<xhtml:br/>exit;</xhtml:div>}}</xhtml:div>
      </Example_Code>
      <Body_Text>So it is open to <xhtml:script>alert(1)</xhtml:script> XSS.</Body_Text>
    </Demonstrative_Example>
  </Demonstrative_Examples>
</Weakness>"""


def test_capec_example_instances_keep_the_code_box():
    d = json.loads(md.capec_details(ET.fromstring(CAPEC)))
    first, second = d["example_instances_blocks"]
    assert first[0] == {"p": "The backslash is a good example."}
    assert first[1] == {"code": "Original String: C:\\\\winnt\n\n<parsing layer>\n\nFinal String: C:\\winnt",
                        "nature": "Informative"}
    assert first[2] == {"p": "Each layer removes one."}
    assert second == [{"p": "Just a sentence."}]
    # the old flattened strings are still there for the current UI
    assert d["example_instances"][1] == "Just a sentence."


def test_capec_mitigations_extended_and_step_titles():
    d = json.loads(md.capec_details(ET.fromstring(CAPEC)))
    assert d["mitigations"] == ["Validate input.", "Use one of:an allow listcanonical forms"]
    assert d["mitigations_blocks"] == [[{"p": "Validate input."}],
                                       [{"p": "Use one of:"}, {"ul": ["an allow list", "canonical forms"]}]]
    assert d["extended_description_blocks"] == [{"p": "Plain words only."}]
    one, two = d["execution_flow"]
    assert one["title"] == "Find inputs" and one["body"] == "The attacker looks for inputs."
    assert one["description"].startswith("[Find inputs]")      # old key unchanged
    assert "title" not in two and "body" not in two


def test_cwe_demonstrative_examples_and_mitigation_blocks():
    details, _ = md.cwe_details(ET.fromstring(CWE))
    d = json.loads(details)
    assert d["extended_description_blocks"] == [{"p": "First."}, {"p": "Second bold part."}]
    assert d["potential_mitigations"][0]["description_blocks"] == [{"p": "Encode output:"}, {"code": "htmlEncode(x)"}]
    (demo,) = d["demonstrative_examples"]
    assert demo["title"] == "Reflected"
    intro, code, body = demo["blocks"]
    assert intro == {"p": "The code echoes a parameter."}
    assert code == {"code": "if (x) {\n    echo $u;\n    exit;\n}", "lang": "PHP", "nature": "Bad"}
    assert body == {"p": "So it is open to alert(1) XSS."}           # tags become text, never markup


def test_blocks_are_capped():
    br = "<xhtml:br/>".join("x" * 50 for _ in range(200))
    many = "".join(f"<xhtml:p>p{i}</xhtml:p>" for i in range(100))
    el = ET.fromstring(f'<Example {NS}><xhtml:div style="margin-left:1em;">{br}</xhtml:div>{many}</Example>')
    blocks = md._blocks(el)
    assert len(blocks) == md.BLOCKS
    assert len(blocks[0]["code"]) == md.CODE
    demos = "".join(f"<Demonstrative_Example><Intro_Text>d{i}</Intro_Text></Demonstrative_Example>" for i in range(15))
    assert len(md._demos(ET.fromstring(f"<Demonstrative_Examples {CWE_NS}>{demos}</Demonstrative_Examples>"))) == md.DEMOS


def test_absurd_nesting_is_skipped_not_fatal():
    deep = "<xhtml:div>" * 1500 + "x" + "</xhtml:div>" * 1500
    el = ET.fromstring(f"<Example {NS}>{deep}</Example>")
    assert md._blocks(el) == []
    assert md._code_text(el) == ""
