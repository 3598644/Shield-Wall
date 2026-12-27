// How the owner's page looks. A band the colour of deep water, with the wall of
// painted shields standing on its edge. Everything else stays quiet.

export const STYLE = `
:root{color-scheme:light dark;--page:#f1f4f3;--ink:#1c2422;--soft:#55625e;--line:#ccd5d1;--field:#fff;--band:#17343b;--alarm:#7a241b;--on:#f1f4f3;--dim:#b5cacb;--hit:#b23a2c;--good:#1f6b4f;--bad:#a32c1f;--weld:#e0a92e;--slab:Rockwell,"Rockwell Nova","Roboto Slab","DejaVu Serif","Sitka Small",serif}
@media (prefers-color-scheme:dark){:root{--page:#0e1514;--ink:#e6ecea;--soft:#9dada8;--line:#33403c;--field:#18211f;--band:#143037;--alarm:#64211a;--hit:#e5796a;--good:#6fc9a5;--bad:#f39a8c}}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:1.5rem}
body{margin:0 0 4rem;background:var(--page);color:var(--ink);font:1.05rem/1.5 system-ui,sans-serif}
h1,h2,h3{margin:0;font-family:var(--slab);font-weight:700;text-wrap:balance}
h1{font-size:clamp(2.2rem,9.5vw,3.6rem);line-height:1.05;letter-spacing:-.015em}
h2{font-size:1.6rem;line-height:1.2}
h3{font-size:1.25rem;line-height:1.3;overflow-wrap:anywhere}
p,ul,ol,dl,dd,form{margin:0}
ul,ol{padding:0;list-style:none}
a{color:inherit;text-underline-offset:.2em}
.soft,time,dt{color:var(--soft);font-size:.95rem}
.bad{color:var(--bad)}
.band{display:flow-root;background:var(--band);color:var(--on);padding:0 max(1.25rem,calc(50vw - 23rem))}
.band.alarm{background:var(--alarm)}
.top{display:flex;align-items:center;justify-content:space-between;padding-top:.6rem;color:var(--dim)}
.alarm .top{color:#f0cfc9}
.headline{padding:2.2rem 0 1.8rem}
.headline p,.headline ul{max-width:36rem;margin-top:.7rem;font-size:1.15rem}
.headline li+li{margin-top:.6rem}
.wall{--s:clamp(3.6rem,calc((min(100vw,48rem) - 3.2rem)/(var(--n)*.78 + .45)),8.5rem);display:flex;flex-wrap:wrap;padding-left:calc(var(--s)*.22);margin-bottom:-2.6rem}
.wall a{position:relative;width:var(--s);height:var(--s);margin:0 0 0 calc(var(--s)*-.22);border-radius:50%}
.wall svg{display:block;width:100%;height:100%;filter:drop-shadow(0 .25rem .3rem rgb(0 0 0/.35))}
.wall a+.free{margin-left:.5rem}
.free svg{fill:var(--page);stroke:var(--soft);stroke-width:2.5;stroke-dasharray:7 6;filter:none}
.free path{stroke-width:5;stroke-dasharray:none;stroke-linecap:round}
main{padding:5rem max(1.25rem,calc(50vw - 23rem)) 0}
h2+p{margin-top:.35rem}
main>section+section{margin-top:3rem}
button{min-height:2.75rem;padding:.4rem 1rem;border:1.5px solid var(--soft);border-radius:.35rem;background:none;color:var(--ink);font:600 1rem/1.2 system-ui,sans-serif;cursor:pointer}
button:hover{border-color:var(--ink)}
button.main{width:100%;margin-top:1.1rem;border-color:var(--weld);background:var(--weld);color:#1c2422}
.top button{padding:.4rem 0;border-color:transparent;color:inherit;font-weight:400;text-decoration:underline;text-underline-offset:.2em}
:focus-visible{outline:3px solid var(--ink);outline-offset:2px}
.band :focus-visible{outline-color:var(--weld);box-shadow:0 0 0 6px #1c2422}
details>summary{cursor:pointer}
.intruders{margin-top:.6rem;border-bottom:1px solid var(--line)}
.intruders>li{border-top:1px solid var(--line)}
.intruders summary{display:grid;grid-template-columns:3.1rem 1fr auto 1.4rem;padding:.85rem 0;list-style:none}
summary::-webkit-details-marker{display:none}
.intruders summary::after{grid-area:1/4;place-self:start end;width:.5rem;height:.5rem;margin-top:.45rem;border:solid var(--soft);border-width:0 2px 2px 0;transform:rotate(45deg);content:""}
.intruders details[open]>summary::after{margin-top:.7rem;transform:rotate(225deg)}
.rings{grid-row:1/3;align-self:center;width:2.2rem;height:2.2rem;fill:none;stroke:var(--line);stroke-width:2.6}
.rings .hit{stroke:var(--hit)}
.who{font-weight:650}
.when{padding-left:.6rem;color:var(--soft);font-size:.95rem;line-height:1.65}
.what{grid-column:2/4;color:var(--soft)}
.intruders ol,.intruders dl,.intruders form{margin:0 0 1rem 3.1rem}
.trail li,dl div{display:grid;grid-template-columns:6.2rem 1fr;padding:.2rem 0}
.trail div,dd{min-width:0;overflow-wrap:anywhere}
.intruders dl{padding-top:.75rem;border-top:1px solid var(--line)}
article{display:grid;grid-template-columns:3.6rem 1fr auto;gap:0 1.1rem;padding:1.35rem 0 .75rem;border-bottom:1px solid var(--line)}
article .shield{width:3.6rem;height:3.6rem}
article>details{grid-column:2/4}
h4{margin:.6rem 0 0;font-size:1rem}
.checks{margin:.35rem 0}
.checks li{display:grid;grid-template-columns:1.5rem 1fr}
.checks li::before{content:"\\2713";font-weight:800;color:var(--good)}
.checks .wrong::before{content:"!";color:var(--bad)}
.buttons{display:flex;flex-wrap:wrap;align-items:start;gap:.6rem}
article details>summary{padding:.6rem 0;color:var(--soft);text-decoration:underline;text-underline-offset:.2em}
article details form{margin:1rem 0}
.remove{padding:1rem 0 .6rem;border-top:1px solid var(--line)}
.remove form{margin:0 0 .4rem}
label{display:block;margin-bottom:.35rem;font-weight:600}
input[type=password],textarea{display:block;width:100%;padding:.6rem .8rem;border:1.5px solid var(--soft);border-radius:.35rem;background:var(--field);color:var(--ink);font:1rem/1.5 system-ui,sans-serif}
textarea+p{margin:.4rem 0 .8rem}
#add summary{display:flex;align-items:center;gap:.7rem;list-style:none}
#add summary::before{width:1.5rem;font:700 1.8rem/1 var(--slab);color:var(--soft);content:"+"}
#add details[open]>summary::before{content:"\\2212"}
.steps{max-width:36rem;padding-left:1.4rem;margin:.9rem 0;list-style:decimal}
.steps li+li{margin-top:.6rem}
.steps li::marker{font-weight:700}
.door{max-width:28rem;margin:auto;padding:13vh 1.5rem 0}
.door .shield{width:7rem;height:7rem;margin:0 0 1.3rem -.3rem}
.door h1{margin-bottom:1.3rem;font-size:2.1rem;line-height:1.15}
.door form p{margin-top:.45rem}
@media (max-width:30rem){
article{grid-template-columns:3.2rem 1fr}
article .shield{width:3.2rem;height:3.2rem}
article>.buttons{grid-column:2;margin-top:.8rem}
article>details{grid-column:1/3;margin-top:.3rem}
article>details>summary{margin-left:4.3rem}
.intruders summary{grid-template-columns:3.1rem 1fr 1.4rem}
.intruders summary::after{grid-area:1/3}
.rings{grid-row:1/4}
.when,.what{grid-column:2}
.when{grid-row:3;padding:0}
.intruders ol,.intruders dl,.intruders form{margin-left:0}}
@media (prefers-reduced-motion:no-preference){
.wall a{animation:close .6s cubic-bezier(.2,.9,.3,1.1) backwards}
@keyframes close{from{transform:translateX(calc(var(--s)*.35*(var(--i) + 1))) rotate(25deg);opacity:0}}}
`;
