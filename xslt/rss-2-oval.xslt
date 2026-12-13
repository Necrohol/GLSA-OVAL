<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"
  xmlns:oval-def="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">

  <xsl:output method="xml" indent="yes" encoding="UTF-8"/>

  <!-- Root mapping to oval_definitions -->
  <xsl:template match="/rss/channel">
    <oval_definitions
      xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
      xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"
      xmlns:xsi="http://w3.org">

      <generator>
        <oval:product_name>RSS-to-OVAL XSLT</oval:product_name>
        <oval:schema_version>5.11.2</oval:schema_version>
        <oval:timestamp>2026-12-13T00:00:00Z</oval:timestamp>
      </generator>

      <definitions>
        <xsl:for-each select="item">
          <!-- Generate a unique sequential OVAL ID -->
          <xsl:variable name="def-id" select="concat('oval:org.custom.rss:def:', position())"/>

          <definition id="{$def-id}" version="1" class="vulnerability">
            <metadata>
              <title><xsl:value-of select="title"/></title>
              
              <!-- Reference pointing back to the RSS item URL -->
              <reference source="VENDOR_ADVISORY" ref_url="{link}">
                <xsl:attribute name="ref_id">
                  <xsl:choose>
                    <xsl:when test="contains(title, 'CVE-')">
                      <xsl:value-of select="concat('CVE-', substring-before(concat(substring-after(title, 'CVE-'), ' '), ' '))"/>
                    </xsl:when>
                    <xsl:otherwise>
                      <xsl:value-of select="concat('ITEM-', position())"/>
                    </xsl:otherwise>
                  </xsl:choose>
                </xsl:attribute>
              </reference>

              <description><xsl:value-of select="description"/></description>
            </metadata>

            <!-- Placeholder criteria block: OVAL scanners require at least one criterion -->
            <criteria operator="AND">
              <criterion comment="Placeholder test - replace with platform test" test_ref="oval:org.custom.rss:tst:1"/>
            </criteria>
          </definition>
        </xsl:for-each>
      </definitions>

      <!-- Stub tests/objects/states required for schema compliance -->
      <tests>
        <!-- Define platform-specific tests (e.g., rpminfo_test, registry_test) here -->
      </tests>
      <objects/>
      <states/>

    </oval_definitions>
  </xsl:template>
</xsl:stylesheet>
