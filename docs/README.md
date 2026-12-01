# Docs/assets

This folder contain documentation and files for this.

## SVG rules

After export file as SVG, be sure you remove `heigh` attribute from root element:
```xml
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1815.350635697266 691.4256145376493" width="1000" <!--height="1000"-->>
    ...
</svg>
```