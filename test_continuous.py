from docx import Document
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches

def set_two_columns(section):
    sectPr = section._sectPr
    for c in sectPr.findall(qn('w:cols')):
        sectPr.remove(c)
    cols = OxmlElement('w:cols')
    cols.set(qn('w:num'), '2')
    cols.set(qn('w:space'), '360')
    sectPr.append(cols)

doc = Document()

s1 = doc.sections[0]
doc.add_paragraph("This is the TITLE in ONE COLUMN")
doc.add_paragraph("This is the AUTHOR in ONE COLUMN")

# Built-in way to add a continuous section break
s2 = doc.add_section(WD_SECTION.CONTINUOUS)
set_two_columns(s2)

doc.add_paragraph("This is column 1 text. " * 30)
doc.add_paragraph("This is column 2 text? " * 30)

doc.save("test_continuous.docx")
print("Done")
