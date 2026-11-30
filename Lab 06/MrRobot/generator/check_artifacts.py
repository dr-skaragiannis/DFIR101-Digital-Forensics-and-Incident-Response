import sqlite3, sys, collections
c = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)
for r in c.execute("""select at.display_name, count(*) from blackboard_artifacts a
    join blackboard_artifact_types at on a.artifact_type_id=at.artifact_type_id group by 1 order by 1"""):
    print(r)
want = sys.argv[2].split(",") if len(sys.argv) > 2 else []
for w in want:
    print("==", w)
    rows = c.execute("""select a.artifact_id, t.type_name, coalesce(b.value_text, cast(b.value_int64 as text), cast(b.value_int32 as text))
        from blackboard_artifacts a join blackboard_artifact_types at on a.artifact_type_id=at.artifact_type_id
        join blackboard_attributes b on b.artifact_id=a.artifact_id join blackboard_attribute_types t on t.attribute_type_id=b.attribute_type_id
        where at.display_name=?""", (w,)).fetchall()
    arts = collections.OrderedDict()
    for aid, tn, v in rows:
        arts.setdefault(aid, {})[tn.replace("TSK_", "")] = (v or "")[:90]
    for d in list(arts.values())[:40]:
        print(" ", d)
