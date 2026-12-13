<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"
  xmlns:ind-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
  xmlns:date="http://exslt.org/dates-and-times"
  xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  exclude-result-prefixes="date">

  <xsl:output method="xml" indent="yes" encoding="UTF-8"/>

  <!-- Advisory feed only: an RSS item has no version data, so each definition evaluates to "unknown" -->
  <xsl:param name="timestamp" select="substring(date:date-time(), 1, 19)"/>

  <!-- Root mapping to oval_definitions -->
  <xsl:template match="/rss/channel">
    <oval_definitions
      xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
      xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5">

      <generator>
        <oval:product_name>RSS-to-OVAL XSLT</oval:product_name>
        <oval:schema_version>5.11.1</oval:schema_version>
        <oval:timestamp><xsl:value-of select="$timestamp"/></oval:timestamp>
      </generator>

      <definitions>
        <xsl:for-each select="item">
          <!-- ID from the digits in the item link, so it survives new items; else position -->
          <xsl:variable name="digits" select="translate(link, translate(link, '0123456789', ''), '')"/>
          <xsl:variable name="num">
            <xsl:choose>
              <xsl:when test="$digits != '' and not(starts-with($digits, '0'))"><xsl:value-of select="$digits"/></xsl:when>
              <xsl:otherwise><xsl:value-of select="position()"/></xsl:otherwise>
            </xsl:choose>
          </xsl:variable>
          <xsl:variable name="def-id" select="concat('oval:org.custom.rss:def:', $num)"/>

          <definition id="{$def-id}" version="1" class="miscellaneous">
            <metadata>
              <title><xsl:value-of select="title"/></title>
              
              <!-- Reference pointing back to the RSS item URL -->
              <reference source="VENDOR_ADVISORY" ref_url="{link}">
                <xsl:attribute name="ref_id">
                  <xsl:choose>
                    <xsl:when test="contains(title, 'CVE-')">
                      <xsl:value-of select="concat('CVE-', substring-before(concat(translate(substring-after(title, 'CVE-'), ':,;()[]', '       '), ' '), ' '))"/>
                    </xsl:when>
                    <xsl:otherwise>
                      <xsl:value-of select="concat('ITEM-', position())"/>
                    </xsl:otherwise>
                  </xsl:choose>
                </xsl:attribute>
              </reference>

              <description><xsl:value-of select="description"/></description>
            </metadata>

            <criteria>
              <criterion comment="No automated check for this advisory" test_ref="oval:org.custom.rss:tst:1"/>
            </criteria>
          </definition>
        </xsl:for-each>
      </definitions>

      <tests>
        <!-- Replace with platform tests (e.g. textfilecontent54_test) when version data exists -->
        <ind-def:unknown_test id="oval:org.custom.rss:tst:1" version="1" check="all"
                              comment="No automated check for this advisory"/>
      </tests>

    </oval_definitions>
  </xsl:template>
</xsl:stylesheet>
