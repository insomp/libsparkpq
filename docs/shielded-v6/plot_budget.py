"""Compare the observed median-size v5 and v6 large-population proof fields."""
import argparse
import csv
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager, patheffects


def read_components(csv_path):
    with csv_path.open(newline="", encoding="utf-8") as handle:
        trials = [r for r in csv.DictReader(handle)
                  if int(r["headers"]) == 2**24 and r["independently_verified"] == "1"]
    if not trials:
        raise ValueError("No verified trials with 2^24 headers")
    middle = median(int(r["proof_bytes"]) for r in trials)
    row = next((r for r in trials if int(r["proof_bytes"]) == middle), None)
    if row is None:
        raise ValueError("No individual trial has the median proof size")
    values = [
        sum(int(row[f"member_{i}_bytes"]) for i in range(3)),
        int(row["value_bytes"]),
        int(row["device_0_bytes"]),
        int(row["device_1_bytes"]),
    ]
    if sum(values) + int(row["common_challenge_bytes"]) != int(row["proof_bytes"]):
        raise ValueError("Component lengths do not reproduce the observed proof")
    return values


def draw(v5_path, v6_path, output):
    face = font_manager.findfont("Latin Modern Roman", fallback_to_default=False) if any(
        f.name == "Latin Modern Roman" for f in font_manager.fontManager.ttflist) else None
    font = (font_manager.FontProperties(fname=face) if face
            else font_manager.FontProperties(family="STIXGeneral"))
    plt.rcParams.update({"font.family":font.get_name(), "pdf.fonttype":42, "axes.linewidth":.6})
    fig, ax = plt.subplots(figsize=(6.35, 3.3))
    fig.subplots_adjust(left=.24, bottom=.16, right=.96, top=.86)
    groups = (3,2,1,0)
    for name, offset, color, path in (("Version 5",.16,"#92979b",v5_path),
                                      ("Version 6",-.16,"#234454",v6_path)):
        bodies = read_components(path)
        values = (sum(bodies)+32, bodies[0], bodies[1], bodies[2]+bodies[3])
        for i,(y,value) in enumerate(zip(groups,values)):
            x=value/1024
            ax.barh(y+offset,x,height=.27,color=color,edgecolor="black",linewidth=.35,
                    label=name if i==0 else None,zorder=2)
            ax.text(x+2.5,y+offset,f"{x:.1f}",va="center",fontsize=8.5)
    line=ax.axvline(20,linestyle=(0,(3,2)),color="black",linewidth=.9,zorder=4)
    line.set_path_effects([patheffects.Stroke(linewidth=2,foreground="white"),patheffects.Normal()])
    ax.text(20,1.03,"20 KiB target",transform=ax.get_xaxis_transform(),ha="center",fontsize=9)
    ax.set(yticks=groups,yticklabels=("Complete proof","Three memberships","Value and balance","Device responses"),
           xlim=(0,307),ylim=(-.51,3.52),xlabel="Serialized size (KiB)")
    ax.set_xticks(range(0,301,50))
    ax.grid(axis="x",color="#dedede",linewidth=.5)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y",length=0,labelsize=10)
    ax.tick_params(axis="x",length=2,labelsize=9)
    for side in ("top","right","left"):
        ax.spines[side].set_visible(False)
    ax.legend(loc="lower right",bbox_to_anchor=(1,1.0),ncol=2,frameon=False,handlelength=1.5,
              handleheight=.8,fontsize=9.5,columnspacing=1,labelspacing=.2)
    fig.savefig(output,metadata={"Title":"Shielded proof budgets at 2^24 note headers"})
    plt.close(fig)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("v5",type=Path)
    parser.add_argument("v6",type=Path)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    draw(args.v5,args.v6,args.output)
