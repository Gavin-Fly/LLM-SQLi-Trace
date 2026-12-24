# Diagram sources

`fig1.py` to `fig6.py` draw the six diagrams in the main README as SVG (`fig1.py` is the threat model); `records.py` draws "How each record is made" for `dataset/README.md`; `icons.py` and `flow.py` hold the shared icons and layout. To redraw one:

```bash
python3 fig3.py
rsvg-convert -z 1.5 fig3_demo_login_bypass.svg -o ../fig3_demo_login_bypass.png
```

The charts in `../results/` come from the paper.
