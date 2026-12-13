<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://w3.org"
  xmlns:oval="http://mitre.org"
  xmlns:oval-def="http://mitre.org"
  xmlns:win-def="http://mitre.org">

  <xsl:output method="text" encoding="UTF-8"/>

  <!-- Index tests, objects, and states for fast relational lookup -->
  <xsl:key name="testById" match="oval-def:tests/*" use="@id"/>
  <xsl:key name="objById" match="oval-def:objects/*" use="@id"/>
  <xsl:key name="stateById" match="oval-def:states/*" use="@id"/>

  <xsl:template match="/oval-def:oval_definitions">
    <xsl:for-each select="oval-def:definitions/oval-def:definition">
      <!-- Only process definitions containing Windows registry tests -->
      <xsl:variable name="regTests" select="key('testById', .//oval-def:criterion/@test_ref)[self::win-def:registry_test]"/>
      <xsl:if test="count($regTests) &gt; 0">
        <xsl:text>---&#10;</xsl:text>
        <xsl:text>title: </xsl:text><xsl:value-of select="normalize-space(oval-def:metadata/oval-def:title)"/><xsl:text>&#10;</xsl:text>
        <xsl:text>status: experimental&#10;</xsl:text>
        <xsl:text>description: Auto-generated from OVAL </xsl:text><xsl:value-of select="@id"/><xsl:text>&#10;</xsl:text>
        <xsl:text>references:&#10;</xsl:text>
        <xsl:for-each select="oval-def:metadata/oval-def:reference[@source='CVE']">
          <xsl:text>    - https://nist.gov</xsl:text><xsl:value-of select="@ref_id"/><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:text>logsource:&#10;</xsl:text>
        <xsl:text>    category: registry_set&#10;</xsl:text>
        <xsl:text>    product: windows&#10;</xsl:text>
        <xsl:text>detection:&#10;</xsl:text>

        <xsl:for-each select="$regTests">
          <xsl:variable name="obj" select="key('objById', win-def:object/@object_ref)"/>
          <xsl:variable name="ste" select="key('stateById', win-def:state/@state_ref)"/>
          <xsl:text>    selection_</xsl:text><xsl:value-of select="position()"/><xsl:text>:&#10;</xsl:text>
          <xsl:text>        TargetObject|endswith: '\</xsl:text>
          <xsl:value-of select="$obj/win-def:key"/><xsl:text>\</xsl:text><xsl:value-of select="$obj/win-def:name"/><xsl:text>'&#10;</xsl:text>
          <xsl:if test="$ste/win-def:value">
            <xsl:text>        Details|contains: '</xsl:text><xsl:value-of select="$ste/win-def:value"/><xsl:text>'&#10;</xsl:text>
          </xsl:if>
        </xsl:for-each>

        <xsl:text>    condition: 1 of selection_*&#10;</xsl:text>
        <xsl:text>level: medium&#10;&#10;</xsl:text>
      </xsl:if>
    </xsl:for-each>
  </xsl:template>
</xsl:stylesheet>
