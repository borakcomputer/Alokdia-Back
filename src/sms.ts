import { randomBytes, randomUUID, scrypt as scryptCallback } from "node:crypto";
import { promisify } from "node:util";
import type { Db, Collection } from "mongodb";

const scrypt = promisify(scryptCallback);

export type UserRole = "superadmin" | "admin" | "teacher" | "student" | "parent";
export type UserStatus = "active" | "pending" | "disabled";

export type AuthUserRecord = {
  _id: string;
  username: string;
  usernameNormalized: string;
  role: UserRole;
  status: UserStatus;
  displayName?: string;
  permissions?: string[];
  linkedTeacherId?: string;
  linkedStudentId?: string;
  linkedStudentIds?: string[];
  phone?: string;
  email?: string;
};

export type SmsContext = {
  db: Db;
  url: URL;
  method: string;
  ip: string;
  auth: { user: AuthUserRecord; session: { _id: string } } | null;
  readBody: () => Promise<Record<string, unknown>>;
  sendJson: (payload: unknown, status?: number) => void;
};

const publicSubmitAttempts = new Map<string, number[]>();

function allowRateLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const list = (publicSubmitAttempts.get(key) ?? []).filter((t) => now - t < windowMs);
  if (list.length >= limit) {
    publicSubmitAttempts.set(key, list);
    return false;
  }
  list.push(now);
  publicSubmitAttempts.set(key, list);
  return true;
}

function str(val: unknown, max = 500): string {
  return typeof val === "string" ? val.trim().slice(0, max) : "";
}

function num(val: unknown, fallback = 0): number {
  const parsed = Number(val);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function bool(val: unknown, fallback = false): boolean {
  return typeof val === "boolean" ? val : fallback;
}

function arrStr(val: unknown): string[] {
  return Array.isArray(val) ? val.map((x) => str(x, 120)).filter(Boolean) : [];
}

export function isValidSafeUrl(value: string): boolean {
  if (!value) return true;
  if (value.startsWith("data:image/")) {
    return (
      value.length <= 4 * 1024 * 1024 &&
      /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\s]+$/.test(value)
    );
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return value.startsWith("/");
  }
}

export const DEFAULT_GRADING_SCALE = [
  { grade: "A+", gpa: 5.0, minPercent: 80 },
  { grade: "A", gpa: 4.0, minPercent: 70 },
  { grade: "A-", gpa: 3.5, minPercent: 60 },
  { grade: "B", gpa: 3.0, minPercent: 50 },
  { grade: "C", gpa: 2.0, minPercent: 40 },
  { grade: "D", gpa: 1.0, minPercent: 33 },
  { grade: "F", gpa: 0.0, minPercent: 0 },
];

export function computeGradeAndGpa(
  obtained: number,
  fullMarks: number,
  scale = DEFAULT_GRADING_SCALE,
): { grade: string; gpa: number; percent: number } {
  const safeFull = fullMarks > 0 ? fullMarks : 100;
  const percent = Math.max(0, Math.min(100, (obtained / safeFull) * 100));
  const sorted = [...scale].sort((a, b) => b.minPercent - a.minPercent);
  for (const tier of sorted) {
    if (percent >= tier.minPercent) {
      return { grade: tier.grade, gpa: tier.gpa, percent: Number(percent.toFixed(2)) };
    }
  }
  return { grade: "F", gpa: 0.0, percent: Number(percent.toFixed(2)) };
}

export function hasPermission(user: AuthUserRecord | null, permission: string): boolean {
  if (!user || user.status !== "active") return false;
  if (user.role === "superadmin") return true;
  if (user.role === "admin") {
    if (!Array.isArray(user.permissions) || user.permissions.length === 0) return true;
    return user.permissions.includes(permission);
  }
  return false;
}

export function publicExtendedUser(user: AuthUserRecord) {
  return {
    id: user._id,
    username: user.username,
    role: user.role,
    status: user.status,
    displayName: user.displayName ?? user.username,
    permissions: user.permissions ?? [],
    linkedTeacherId: user.linkedTeacherId ?? "",
    linkedStudentId: user.linkedStudentId ?? "",
    linkedStudentIds: user.linkedStudentIds ?? [],
  };
}

async function createPasswordHash(password: string) {
  const salt = randomBytes(16);
  const hash = (await scrypt(password, salt, 64)) as Buffer;
  return {
    salt: salt.toString("hex"),
    passwordHash: Buffer.from(hash).toString("hex"),
  };
}

async function logAudit(
  db: Db,
  actor: AuthUserRecord | null,
  action: string,
  resource: string,
  resourceId: string,
  summary: string,
  details?: Record<string, unknown>,
) {
  try {
    await db.collection("audit_logs").insertOne({
      _id: randomUUID() as unknown as never,
      actorId: actor?._id ?? "public",
      actorUsername: actor?.username ?? "visitor",
      actorRole: actor?.role ?? "public",
      action,
      resource,
      resourceId,
      summary,
      details: details ?? {},
      createdAt: new Date(),
    });
  } catch (err) {
    console.warn("Audit log write skipped:", err);
  }
}

export async function ensureSmsIndexes(db: Db): Promise<void> {
  const safeIdx = async (col: Collection, spec: Record<string, 1 | -1>, unique = false) => {
    try {
      await col.createIndex(spec, unique ? { unique: true } : undefined);
    } catch {
      // Ignore index creation conflicts on existing non-unique datasets
    }
  };

  await Promise.all([
    safeIdx(db.collection("students"), { studentId: 1 }, true),
    safeIdx(db.collection("students"), { className: 1, section: 1, roll: 1 }),
    safeIdx(db.collection("teachers"), { teacherId: 1 }, true),
    safeIdx(db.collection("classes"), { name: 1, section: 1, academicYear: 1 }, true),
    safeIdx(db.collection("admissions"), { applicationId: 1 }, true),
    safeIdx(db.collection("attendance"), { type: 1, date: 1, targetId: 1 }, true),
    safeIdx(db.collection("marks"), { examId: 1, studentId: 1, subjectCode: 1 }, true),
    safeIdx(db.collection("published_results"), { examId: 1, studentId: 1 }, true),
    safeIdx(db.collection("payments"), { receiptNo: 1 }, true),
    safeIdx(db.collection("books"), { bookId: 1 }, true),
    safeIdx(db.collection("audit_logs"), { createdAt: -1 }),
  ]);
}

function mapId<T extends Record<string, unknown>>(doc: T): T & { id: string } {
  const { _id, ...rest } = doc;
  return { id: String(_id ?? ""), ...rest } as T & { id: string };
}

function stripIds(body: Record<string, unknown>): Record<string, unknown> {
  const rest = { ...body };
  delete rest._id;
  delete rest.id;
  return rest;
}

export async function handleSmsRequest(ctx: SmsContext): Promise<boolean> {
  const { db, url, method, ip, auth, readBody, sendJson } = ctx;
  const path = url.pathname;
  const parts = path.split("/").filter(Boolean);

  if (path === "/api/public/teachers" && method === "GET") {
    const docs = await db
      .collection("teachers")
      .find({ published: { $ne: false }, status: { $ne: "archived" } })
      .sort({ order: 1, createdAt: -1 })
      .toArray();
    const items = docs.map((d) => ({
      id: String(d._id),
      teacherId: d.teacherId ?? "",
      nameBn: d.nameBn ?? "",
      nameEn: d.nameEn ?? "",
      photo: d.photo ?? "",
      designation: d.designation ?? "",
      designationEn: d.designationEn ?? "",
      department: d.department ?? "",
      departmentEn: d.departmentEn ?? "",
      subject: d.subject ?? "",
      qualification: d.qualification ?? "",
      experience: d.experience ?? "",
      responsibilities: d.responsibilities ?? "",
      bio: d.bio ?? "",
      bioEn: d.bioEn ?? "",
      type: d.type ?? "teacher",
      joinDate: d.joinDate ?? "",
    }));
    sendJson({ items });
    return true;
  }

  if (path === "/api/public/routines" && method === "GET") {
    const className = url.searchParams.get("className")?.trim();
    const section = url.searchParams.get("section")?.trim();
    const filter: Record<string, unknown> = {};
    if (className && className !== "all") filter.className = className;
    if (section && section !== "all") filter.section = section;
    const docs = await db.collection("routines").find(filter).sort({ className: 1, day: 1, period: 1 }).toArray();
    sendJson({ items: docs.map(mapId) });
    return true;
  }

  if (path === "/api/public/academic-events" && method === "GET") {
    const docs = await db.collection("academic_events").find({}).sort({ startDate: 1 }).toArray();
    sendJson({ items: docs.map(mapId) });
    return true;
  }

  if (path === "/api/public/books" && method === "GET") {
    const docs = await db.collection("books").find({}).sort({ title: 1 }).toArray();
    const items = docs.map((d) => ({
      id: String(d._id),
      bookId: d.bookId ?? "",
      title: d.title ?? "",
      author: d.author ?? "",
      category: d.category ?? "",
      publisher: d.publisher ?? "",
      shelf: d.shelf ?? "",
      totalCopies: num(d.totalCopies, 1),
      availableCopies: num(d.availableCopies, 0),
    }));
    sendJson({ items });
    return true;
  }

  if (path === "/api/public/classes" && method === "GET") {
    const [classes, subjects] = await Promise.all([
      db.collection("classes").find({}).sort({ name: 1, section: 1 }).toArray(),
      db.collection("subjects").find({}).sort({ className: 1, code: 1 }).toArray(),
    ]);
    sendJson({ classes: classes.map(mapId), subjects: subjects.map(mapId) });
    return true;
  }

  if (path === "/api/public/exams" && method === "GET") {
    const docs = await db
      .collection("exams")
      .find({ status: { $in: ["scheduled", "locked", "published"] } })
      .sort({ startDate: -1 })
      .toArray();
    sendJson({ items: docs.map(mapId) });
    return true;
  }

  if (path === "/api/public/admissions" && method === "POST") {
    if (!allowRateLimit(`adm:${ip}`, 10, 15 * 60_000)) {
      sendJson({ error: "অনেকগুলো আবেদন পাঠানো হয়েছে। কিছুক্ষণ পর চেষ্টা করুন।" }, 429);
      return true;
    }
    const body = await readBody();
    const studentNameBn = str(body.studentNameBn, 120);
    const studentNameEn = str(body.studentNameEn, 120);
    const applyingClass = str(body.applyingClass, 40);
    const guardianName = str(body.guardianName, 120);
    const guardianPhone = str(body.guardianPhone, 25);
    const photo = str(body.photo, 4 * 1024 * 1024);

    if (!studentNameBn || !applyingClass || !guardianName || guardianPhone.length < 6) {
      sendJson({ error: "শিক্ষার্থীর নাম, শ্রেণি, অভিভাবকের নাম এবং সঠিক ফোন নম্বর আবশ্যক।" }, 400);
      return true;
    }
    if (photo && !isValidSafeUrl(photo)) {
      sendJson({ error: "ছবির ফরম্যাট সঠিক নয় (JPEG/PNG/WebP হতে হবে)।" }, 400);
      return true;
    }

    const year = str(body.academicYear, 16) || String(new Date().getFullYear());
    const suffix = randomBytes(3).toString("hex").toUpperCase();
    const applicationId = `AHS-${year}-${suffix}`;
    const doc = {
      _id: randomUUID(),
      applicationId,
      academicYear: year,
      applyingClass,
      group: str(body.group, 40),
      studentNameBn,
      studentNameEn,
      dob: str(body.dob, 30),
      gender: str(body.gender, 20),
      birthRegNo: str(body.birthRegNo, 40),
      previousSchool: str(body.previousSchool, 160),
      previousClass: str(body.previousClass, 40),
      guardianName,
      guardianRelation: str(body.guardianRelation, 40) || "Parent",
      guardianPhone,
      guardianEmail: str(body.guardianEmail, 120),
      address: str(body.address, 300),
      photo,
      documents: Array.isArray(body.documents) ? body.documents.slice(0, 5) : [],
      status: "pending",
      remarks: "",
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    await db.collection("admissions").insertOne(doc as unknown as never);
    await logAudit(db, null, "create", "admissions", doc._id, `Online admission ${applicationId}`);
    sendJson(
      {
        ok: true,
        applicationId,
        status: "pending",
        message: "আপনার ভর্তি আবেদন সফলভাবে জমা হয়েছে। আবেদন নম্বরটি সংরক্ষণ করুন।",
      },
      201,
    );
    return true;
  }

  if (path === "/api/public/admissions/track" && method === "GET") {
    const applicationId = url.searchParams.get("applicationId")?.trim().toUpperCase();
    const phone = url.searchParams.get("phone")?.trim();
    if (!applicationId || !phone) {
      sendJson({ error: "আবেদন নম্বর এবং অভিভাবকের মোবাইল নম্বর দিন।" }, 400);
      return true;
    }
    const found = await db.collection("admissions").findOne({ applicationId });
    if (!found || String(found.guardianPhone ?? "").trim() !== phone) {
      sendJson({ error: "প্রদত্ত তথ্য অনুযায়ী কোনো আবেদন পাওয়া যায়নি।" }, 404);
      return true;
    }
    sendJson({
      application: {
        applicationId: found.applicationId,
        academicYear: found.academicYear,
        applyingClass: found.applyingClass,
        studentNameBn: found.studentNameBn,
        studentNameEn: found.studentNameEn,
        guardianName: found.guardianName,
        status: found.status,
        remarks: found.remarks ?? "",
        enrolledStudentId: found.enrolledStudentId ?? "",
        createdAt: found.createdAt,
        updatedAt: found.updatedAt,
      },
    });
    return true;
  }

  if (path === "/api/public/results/lookup" && method === "GET") {
    const studentId = url.searchParams.get("studentId")?.trim();
    const roll = url.searchParams.get("roll")?.trim();
    const className = url.searchParams.get("className")?.trim();
    const academicYear = url.searchParams.get("academicYear")?.trim();
    const examId = url.searchParams.get("examId")?.trim();

    if (!studentId && !(roll && className)) {
      sendJson({ error: "Student ID অথবা শ্রেণি ও রোল নম্বর দিয়ে অনুসন্ধান করুন।" }, 400);
      return true;
    }

    const filter: Record<string, unknown> = {};
    if (studentId) filter.studentId = studentId;
    if (roll) filter.roll = roll;
    if (className) filter.className = className;
    if (academicYear) filter.academicYear = academicYear;
    if (examId) filter.examId = examId;

    const results = await db.collection("published_results").find(filter).sort({ publishedAt: -1 }).limit(10).toArray();
    const safeResults = results.map((r) => ({
      id: String(r._id),
      examId: r.examId,
      examTitle: r.examTitle,
      academicYear: r.academicYear,
      className: r.className,
      section: r.section,
      studentId: r.studentId,
      studentNameBn: r.studentNameBn,
      studentNameEn: r.studentNameEn,
      roll: r.roll,
      totalObtained: r.totalObtained,
      totalFullMarks: r.totalFullMarks,
      percentage: r.percentage,
      gpa: r.gpa,
      overallGrade: r.overallGrade,
      meritPosition: r.meritPosition ?? null,
      passed: r.passed,
      subjects: r.subjects ?? [],
      publishedAt: r.publishedAt,
    }));
    sendJson({ items: safeResults });
    return true;
  }

  if (path === "/api/public/inquiries" && method === "POST") {
    if (!allowRateLimit(`inq:${ip}`, 8, 15 * 60_000)) {
      sendJson({ error: "অনুগ্রহ করে কিছুক্ষণ পর আবার চেষ্টা করুন।" }, 429);
      return true;
    }
    const body = await readBody();
    const name = str(body.name, 100);
    const email = str(body.email, 120);
    const phone = str(body.phone, 25);
    const subject = str(body.subject, 160);
    const message = str(body.message, 2000);
    if (!name || !subject || !message) {
      sendJson({ error: "নাম, বিষয় এবং বার্তা পূরণ করুন।" }, 400);
      return true;
    }
    const doc = {
      _id: randomUUID(),
      type: "contact",
      name,
      email,
      phone,
      subject,
      message,
      studentId: "",
      userId: "",
      status: "open",
      reply: "",
      repliedBy: "",
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    await db.collection("inquiries").insertOne(doc as unknown as never);
    sendJson({ ok: true, id: doc._id, message: "আপনার বার্তা বিদ্যালয় অফিসে পাঠানো হয়েছে।" }, 201);
    return true;
  }

  if (path.startsWith("/api/portal/")) {
    if (!auth) {
      sendJson({ error: "Please sign in to access your portal." }, 401);
      return true;
    }
    const user = auth.user;

    if (path === "/api/portal/me" && method === "GET") {
      const notifications = await db
        .collection("notifications")
        .find({ $or: [{ targetRole: "all" }, { targetRole: user.role }, { targetUserId: user._id }] })
        .sort({ createdAt: -1 })
        .limit(20)
        .toArray();
      sendJson({ user: publicExtendedUser(user), notifications: notifications.map(mapId) });
      return true;
    }

    if (parts[0] === "api" && parts[1] === "portal" && parts[2] === "notifications" && parts[4] === "read" && method === "POST") {
      await db.collection("notifications").updateOne({ _id: parts[3] as unknown as never }, { $addToSet: { readBy: user._id } });
      sendJson({ ok: true });
      return true;
    }

    if (path === "/api/portal/teacher/overview" && method === "GET") {
      if (!["teacher", "admin", "superadmin"].includes(user.role)) {
        sendJson({ error: "Teacher access required." }, 403);
        return true;
      }
      const teacherId = url.searchParams.get("teacherId")?.trim() || user.linkedTeacherId || "";
      const teacher = teacherId ? await db.collection("teachers").findOne({ teacherId }) : null;
      const [classes, subjects, routines, events, exams, students] = await Promise.all([
        db.collection("classes").find({}).sort({ name: 1, section: 1 }).toArray(),
        db.collection("subjects").find(teacherId && user.role === "teacher" ? { teacherId } : {}).toArray(),
        db.collection("routines").find(teacherId && user.role === "teacher" ? { teacherId } : {}).sort({ day: 1, period: 1 }).toArray(),
        db.collection("academic_events").find({}).sort({ startDate: 1 }).toArray(),
        db.collection("exams").find({}).sort({ startDate: -1 }).toArray(),
        db.collection("students").find({ status: "active" }).sort({ className: 1, roll: 1 }).toArray(),
      ]);
      sendJson({
        teacher: teacher ? mapId(teacher) : null,
        classes: classes.map(mapId),
        subjects: subjects.map(mapId),
        routines: routines.map(mapId),
        academicEvents: events.map(mapId),
        exams: exams.map(mapId),
        students: students.map(mapId),
      });
      return true;
    }

    if (path === "/api/portal/student/overview" && method === "GET") {
      if (!["student", "admin", "superadmin"].includes(user.role)) {
        sendJson({ error: "Student access required." }, 403);
        return true;
      }
      const requestedId = url.searchParams.get("studentId")?.trim();
      const studentId = user.role === "student" ? user.linkedStudentId || "" : requestedId || user.linkedStudentId || "";
      if (!studentId) {
        sendJson({ student: null, attendance: [], results: [], routines: [], fees: [], bookIssues: [] });
        return true;
      }
      const student = await db.collection("students").findOne({ studentId });
      if (!student) {
        sendJson({ student: null, attendance: [], results: [], routines: [], fees: [], bookIssues: [] });
        return true;
      }
      const [attendance, results, routines, fees, bookIssues, events] = await Promise.all([
        db.collection("attendance").find({ type: "student", targetId: studentId }).sort({ date: -1 }).limit(90).toArray(),
        db.collection("published_results").find({ studentId }).sort({ publishedAt: -1 }).toArray(),
        db.collection("routines").find({ className: student.className, section: student.section }).sort({ day: 1, period: 1 }).toArray(),
        db.collection("payments").find({ studentId }).sort({ createdAt: -1 }).toArray(),
        db.collection("book_issues").find({ borrowerId: studentId }).sort({ createdAt: -1 }).toArray(),
        db.collection("academic_events").find({}).sort({ startDate: 1 }).toArray(),
      ]);
      sendJson({
        student: mapId(student),
        attendance: attendance.map(mapId),
        results: results.map(mapId),
        routines: routines.map(mapId),
        fees: fees.map(mapId),
        bookIssues: bookIssues.map(mapId),
        academicEvents: events.map(mapId),
      });
      return true;
    }

    if (path === "/api/portal/parent/overview" && method === "GET") {
      if (!["parent", "admin", "superadmin"].includes(user.role)) {
        sendJson({ error: "Parent access required." }, 403);
        return true;
      }
      const linkedIds =
        user.role === "parent"
          ? user.linkedStudentIds?.length
            ? user.linkedStudentIds
            : user.linkedStudentId
              ? [user.linkedStudentId]
              : []
          : arrStr(url.searchParams.get("studentId") ? [url.searchParams.get("studentId")] : []);
      const children = linkedIds.length ? await db.collection("students").find({ studentId: { $in: linkedIds } }).toArray() : [];
      const [attendance, results, payments, feeStructures, routines, inquiries] = await Promise.all([
        linkedIds.length ? db.collection("attendance").find({ type: "student", targetId: { $in: linkedIds } }).sort({ date: -1 }).limit(120).toArray() : [],
        linkedIds.length ? db.collection("published_results").find({ studentId: { $in: linkedIds } }).sort({ publishedAt: -1 }).toArray() : [],
        linkedIds.length ? db.collection("payments").find({ studentId: { $in: linkedIds } }).sort({ createdAt: -1 }).toArray() : [],
        db.collection("fee_structures").find({}).toArray(),
        children.length ? db.collection("routines").find({ className: { $in: children.map((c) => c.className) } }).sort({ day: 1, period: 1 }).toArray() : [],
        db.collection("inquiries").find({ userId: user._id }).sort({ createdAt: -1 }).toArray(),
      ]);
      sendJson({
        children: children.map(mapId),
        attendance: attendance.map(mapId),
        results: results.map(mapId),
        payments: payments.map(mapId),
        feeStructures: feeStructures.map(mapId),
        routines: routines.map(mapId),
        inquiries: inquiries.map(mapId),
      });
      return true;
    }

    if (path === "/api/portal/parent/inquiries" && method === "POST") {
      const body = await readBody();
      const subject = str(body.subject, 160);
      const message = str(body.message, 2000);
      const studentId = str(body.studentId, 60);
      if (!subject || !message) {
        sendJson({ error: "Subject and message are required." }, 400);
        return true;
      }
      const doc = {
        _id: randomUUID(),
        type: "parent",
        name: user.displayName ?? user.username,
        email: user.email ?? "",
        phone: user.phone ?? "",
        subject,
        message,
        studentId,
        userId: user._id,
        status: "open",
        reply: "",
        repliedBy: "",
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      await db.collection("inquiries").insertOne(doc as unknown as never);
      sendJson({ ok: true, id: doc._id }, 201);
      return true;
    }

    sendJson({ error: "Portal endpoint not found." }, 404);
    return true;
  }

  if (!path.startsWith("/api/sms/")) {
    return false;
  }

  if (!auth) {
    sendJson({ error: "Please sign in to continue." }, 401);
    return true;
  }
  const user = auth.user;

  if (path === "/api/sms/dashboard" && method === "GET") {
    if (!["superadmin", "admin"].includes(user.role)) {
      sendJson({ error: "Admin access required." }, 403);
      return true;
    }
    const today = new Date().toISOString().slice(0, 10);
    const [
      totalStudents,
      activeStudents,
      totalTeachers,
      totalClasses,
      pendingAdmissions,
      todayPresent,
      todayAttendanceTotal,
      upcomingExams,
      payments,
      recentAudits,
      openInquiries,
      issuedBooks,
    ] = await Promise.all([
      db.collection("students").countDocuments(),
      db.collection("students").countDocuments({ status: "active" }),
      db.collection("teachers").countDocuments({ status: { $ne: "archived" } }),
      db.collection("classes").countDocuments(),
      db.collection("admissions").countDocuments({ status: "pending" }),
      db.collection("attendance").countDocuments({ type: "student", date: today, status: "present" }),
      db.collection("attendance").countDocuments({ type: "student", date: today }),
      db.collection("exams").find({ status: { $in: ["scheduled", "draft"] } }).limit(5).toArray(),
      db.collection("payments").find({}).toArray(),
      db.collection("audit_logs").find({}).sort({ createdAt: -1 }).limit(10).toArray(),
      db.collection("inquiries").countDocuments({ status: "open" }),
      db.collection("book_issues").countDocuments({ status: "issued" }),
    ]);

    const totalCollected = payments.reduce((sum, p) => sum + num(p.amountPaid, 0), 0);
    const totalDue = payments.reduce(
      (sum, p) => sum + Math.max(0, num(p.amountDue, 0) - num(p.discount, 0) - num(p.amountPaid, 0)),
      0,
    );

    sendJson({
      stats: {
        totalStudents,
        activeStudents,
        totalTeachers,
        totalClasses,
        pendingAdmissions,
        todayPresent,
        todayAttendanceTotal,
        totalCollected,
        totalDue,
        openInquiries,
        issuedBooks,
      },
      upcomingExams: upcomingExams.map(mapId),
      recentAudits: recentAudits.map(mapId),
    });
    return true;
  }

  const crudCollections: Record<string, { col: string; perm: string; uniqueField?: string }> = {
    teachers: { col: "teachers", perm: "teachers", uniqueField: "teacherId" },
    students: { col: "students", perm: "students", uniqueField: "studentId" },
    guardians: { col: "guardians", perm: "students" },
    classes: { col: "classes", perm: "classes" },
    subjects: { col: "subjects", perm: "classes" },
    routines: { col: "routines", perm: "routines" },
    "academic-events": { col: "academic_events", perm: "routines" },
    "fee-structures": { col: "fee_structures", perm: "fees" },
    payments: { col: "payments", perm: "fees", uniqueField: "receiptNo" },
    books: { col: "books", perm: "library", uniqueField: "bookId" },
    notifications: { col: "notifications", perm: "inquiries" },
    inquiries: { col: "inquiries", perm: "inquiries" },
  };

  if (path === "/api/sms/students/promote" && method === "POST") {
    if (!hasPermission(user, "students")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const studentIds = arrStr(body.studentIds);
    const nextClass = str(body.nextClass, 40);
    const nextSection = str(body.nextSection, 30);
    const nextYear = str(body.nextAcademicYear, 20);
    if (!studentIds.length || !nextClass || !nextYear) {
      sendJson({ error: "Students, target class and academic year are required." }, 400);
      return true;
    }
    const targets = await db.collection("students").find({ _id: { $in: studentIds as unknown as never[] } }).toArray();
    let promoted = 0;
    for (const st of targets) {
      const historyEntry = {
        academicYear: st.academicYear ?? "",
        className: st.className ?? "",
        section: st.section ?? "",
        roll: st.roll ?? "",
        promotedAt: new Date().toISOString(),
      };
      await db.collection("students").updateOne(
        { _id: st._id },
        {
          $set: { className: nextClass, section: nextSection || st.section || "A", academicYear: nextYear, updatedAt: new Date() },
          $push: { academicHistory: historyEntry } as unknown as never,
        },
      );
      promoted++;
    }
    await logAudit(db, user, "promote", "students", nextClass, `Promoted ${promoted} students to ${nextClass} (${nextYear})`);
    sendJson({ ok: true, promoted });
    return true;
  }

  if (path === "/api/sms/admissions" && method === "GET") {
    if (!hasPermission(user, "admissions")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const status = url.searchParams.get("status")?.trim();
    const filter: Record<string, unknown> = status && status !== "all" ? { status } : {};
    const items = await db.collection("admissions").find(filter).sort({ createdAt: -1 }).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "admissions" && parts.length === 4 && method === "PATCH") {
    if (!hasPermission(user, "admissions")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const id = parts[3]!;
    const body = await readBody();
    const status = str(body.status, 30);
    if (!["pending", "reviewed", "approved", "rejected"].includes(status)) {
      sendJson({ error: "Invalid admission status." }, 400);
      return true;
    }
    await db.collection("admissions").updateOne(
      { _id: id as unknown as never },
      { $set: { status, remarks: str(body.remarks, 500), updatedAt: new Date() } },
    );
    await logAudit(db, user, "update", "admissions", id, `Admission status changed to ${status}`);
    sendJson({ ok: true });
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "admissions" && parts[4] === "enroll" && method === "POST") {
    if (!hasPermission(user, "admissions") || !hasPermission(user, "students")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const id = parts[3]!;
    const app = await db.collection("admissions").findOne({ _id: id as unknown as never });
    if (!app) {
      sendJson({ error: "Admission application not found." }, 404);
      return true;
    }
    if (app.enrolledStudentId) {
      sendJson({ error: `Already enrolled as ${app.enrolledStudentId}` }, 409);
      return true;
    }
    const body = await readBody();
    const section = str(body.section, 20) || "A";
    const roll = str(body.roll, 20) || String(Math.floor(100 + Math.random() * 900));
    const year = str(app.academicYear, 16) || String(new Date().getFullYear());
    const count = await db.collection("students").countDocuments();
    const studentId = str(body.studentId, 40) || `STU-${year}-${String(count + 1).padStart(4, "0")}`;
    if (await db.collection("students").findOne({ studentId })) {
      sendJson({ error: `Student ID ${studentId} already exists.` }, 409);
      return true;
    }
    const studentDoc = {
      _id: randomUUID(),
      studentId,
      nameBn: app.studentNameBn,
      nameEn: app.studentNameEn || "",
      photo: app.photo || "",
      dob: app.dob || "",
      gender: app.gender || "",
      bloodGroup: "",
      phone: app.guardianPhone || "",
      email: app.guardianEmail || "",
      address: app.address || "",
      admissionDate: new Date().toISOString().slice(0, 10),
      className: app.applyingClass,
      section,
      roll,
      academicYear: year,
      status: "active",
      guardianName: app.guardianName,
      guardianRelation: app.guardianRelation || "Parent",
      guardianPhone: app.guardianPhone,
      academicHistory: [],
      documents: app.documents ?? [],
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    await db.collection("students").insertOne(studentDoc as unknown as never);
    await db.collection("admissions").updateOne(
      { _id: id as unknown as never },
      { $set: { status: "approved", enrolledStudentId: studentId, updatedAt: new Date() } },
    );
    await logAudit(db, user, "enroll", "admissions", id, `Enrolled ${app.applicationId} as ${studentId}`);
    sendJson({ ok: true, studentId, student: mapId(studentDoc) }, 201);
    return true;
  }

  if (path === "/api/sms/attendance" && method === "GET") {
    if (!hasPermission(user, "attendance") && user.role !== "teacher") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const filter: Record<string, unknown> = {};
    const type = url.searchParams.get("type")?.trim();
    const date = url.searchParams.get("date")?.trim();
    const className = url.searchParams.get("className")?.trim();
    const section = url.searchParams.get("section")?.trim();
    const targetId = url.searchParams.get("targetId")?.trim();
    if (type) filter.type = type;
    if (date) filter.date = date;
    if (className && className !== "all") filter.className = className;
    if (section && section !== "all") filter.section = section;
    if (targetId) filter.targetId = targetId;
    const items = await db.collection("attendance").find(filter).sort({ date: -1, roll: 1 }).limit(500).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (path === "/api/sms/attendance/bulk" && method === "POST") {
    if (!hasPermission(user, "attendance") && user.role !== "teacher") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const type = str(body.type, 20) === "teacher" ? "teacher" : "student";
    if (type === "teacher" && !hasPermission(user, "attendance")) {
      sendJson({ error: "Only admins can mark teacher attendance." }, 403);
      return true;
    }
    const date = str(body.date, 20);
    const className = str(body.className, 40);
    const section = str(body.section, 30);
    const academicYear = str(body.academicYear, 20) || String(new Date().getFullYear());
    const entries = Array.isArray(body.entries) ? body.entries : [];
    const allowOverwrite = bool(body.allowOverwrite, false);
    if (!date || !entries.length) {
      sendJson({ error: "Date and attendance entries are required." }, 400);
      return true;
    }

    let inserted = 0;
    let updated = 0;
    let skipped = 0;
    for (const raw of entries) {
      if (!raw || typeof raw !== "object") continue;
      const entry = raw as Record<string, unknown>;
      const targetId = str(entry.targetId, 60);
      const status = str(entry.status, 20);
      if (!targetId || !["present", "absent", "late", "leave"].includes(status)) continue;
      const existing = await db.collection("attendance").findOne({ type, date, targetId });
      if (existing) {
        if (!allowOverwrite) {
          skipped++;
          continue;
        }
        if (existing.status !== status) {
          await db.collection("attendance").updateOne(
            { _id: existing._id },
            {
              $set: { status, remarks: str(entry.remarks, 200), updatedAt: new Date() },
              $push: {
                history: {
                  previousStatus: existing.status,
                  newStatus: status,
                  changedBy: user.username,
                  reason: str(entry.reason, 200) || "Correction",
                  changedAt: new Date().toISOString(),
                },
              } as unknown as never,
            },
          );
          updated++;
        }
      } else {
        await db.collection("attendance").insertOne({
          _id: randomUUID(),
          type,
          date,
          academicYear,
          className,
          section,
          targetId,
          targetName: str(entry.targetName, 120),
          roll: str(entry.roll, 20),
          status,
          markedBy: user.username,
          remarks: str(entry.remarks, 200),
          history: [],
          createdAt: new Date(),
          updatedAt: new Date(),
        } as unknown as never);
        inserted++;
      }
    }
    await logAudit(db, user, "attendance", "attendance", `${type}:${date}`, `Marked ${inserted} new, ${updated} updated, ${skipped} skipped`);
    sendJson({ ok: true, inserted, updated, skipped });
    return true;
  }

  if (path === "/api/sms/exams" && method === "GET") {
    if (!hasPermission(user, "exams") && user.role !== "teacher") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const items = await db.collection("exams").find({}).sort({ startDate: -1, createdAt: -1 }).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (path === "/api/sms/exams" && method === "POST") {
    if (!hasPermission(user, "exams")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const titleBn = str(body.titleBn, 160);
    const className = str(body.className, 40);
    const academicYear = str(body.academicYear, 20);
    if (!titleBn || !className || !academicYear) {
      sendJson({ error: "Exam title, class and academic year are required." }, 400);
      return true;
    }
    const doc = {
      _id: randomUUID(),
      titleBn,
      titleEn: str(body.titleEn, 160),
      examType: str(body.examType, 60) || "Term",
      academicYear,
      className,
      startDate: str(body.startDate, 30),
      endDate: str(body.endDate, 30),
      status: "scheduled",
      gradingScale: Array.isArray(body.gradingScale) ? body.gradingScale : DEFAULT_GRADING_SCALE,
      schedule: Array.isArray(body.schedule) ? body.schedule : [],
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    await db.collection("exams").insertOne(doc as unknown as never);
    await logAudit(db, user, "create", "exams", doc._id, `Created exam ${titleBn}`);
    sendJson({ ok: true, item: mapId(doc) }, 201);
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "exams" && parts.length === 4) {
    if (!hasPermission(user, "exams")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const id = parts[3]!;
    if (method === "PATCH") {
      const body = await readBody();
      const rest = stripIds(body);
      await db.collection("exams").updateOne({ _id: id as unknown as never }, { $set: { ...rest, updatedAt: new Date() } });
      await logAudit(db, user, "update", "exams", id, "Updated exam details");
      sendJson({ ok: true });
      return true;
    }
    if (method === "DELETE") {
      await db.collection("exams").deleteOne({ _id: id as unknown as never });
      await db.collection("marks").deleteMany({ examId: id });
      await db.collection("published_results").deleteMany({ examId: id });
      await logAudit(db, user, "delete", "exams", id, "Deleted exam and associated marks");
      sendJson({ ok: true });
      return true;
    }
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "exams" && parts[4] === "lock" && method === "POST") {
    if (!hasPermission(user, "exams")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const id = parts[3]!;
    const body = await readBody();
    const lock = bool(body.locked, true);
    const exam = await db.collection("exams").findOne({ _id: id as unknown as never });
    if (!exam) {
      sendJson({ error: "Exam not found." }, 404);
      return true;
    }
    const nextStatus = lock ? "locked" : exam.status === "published" ? "published" : "scheduled";
    await db.collection("exams").updateOne({ _id: id as unknown as never }, { $set: { status: nextStatus, updatedAt: new Date() } });
    await logAudit(db, user, lock ? "lock" : "unlock", "exams", id, `Exam status set to ${nextStatus}`);
    sendJson({ ok: true, status: nextStatus });
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "exams" && parts[4] === "publish" && method === "POST") {
    if (!hasPermission(user, "exams")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const examId = parts[3]!;
    const exam = await db.collection("exams").findOne({ _id: examId as unknown as never });
    if (!exam) {
      sendJson({ error: "Exam not found." }, 404);
      return true;
    }
    const marks = await db.collection("marks").find({ examId }).toArray();
    if (!marks.length) {
      sendJson({ error: "No marks entered for this exam yet." }, 400);
      return true;
    }
    const scale = Array.isArray(exam.gradingScale) ? exam.gradingScale : DEFAULT_GRADING_SCALE;
    const byStudent = new Map<string, typeof marks>();
    for (const m of marks) {
      const sid = String(m.studentId ?? "");
      const arr = byStudent.get(sid) ?? [];
      arr.push(m);
      byStudent.set(sid, arr);
    }
    const studentDocs = await db.collection("students").find({ studentId: { $in: Array.from(byStudent.keys()) } }).toArray();
    const studentMap = new Map(studentDocs.map((s) => [String(s.studentId), s]));
    const computed: Array<Record<string, unknown>> = [];

    for (const [studentId, list] of byStudent.entries()) {
      const st = studentMap.get(studentId);
      let totalObtained = 0;
      let totalFullMarks = 0;
      let gpaSum = 0;
      let failedAny = false;
      const subjects = list.map((m) => {
        const total = num(m.total, 0);
        const fullMarks = num(m.fullMarks, 100);
        const g = computeGradeAndGpa(total, fullMarks, scale);
        if (g.grade === "F") failedAny = true;
        totalObtained += total;
        totalFullMarks += fullMarks;
        gpaSum += g.gpa;
        return {
          subjectCode: m.subjectCode,
          subjectName: m.subjectName,
          written: num(m.written, 0),
          mcq: num(m.mcq, 0),
          practical: num(m.practical, 0),
          continuous: num(m.continuous, 0),
          total,
          fullMarks,
          grade: g.grade,
          gpa: g.gpa,
        };
      });
      const avgGpa = failedAny ? 0 : Number((gpaSum / Math.max(1, subjects.length)).toFixed(2));
      const overall = failedAny
        ? { grade: "F", gpa: 0, percent: totalFullMarks ? Number(((totalObtained / totalFullMarks) * 100).toFixed(2)) : 0 }
        : computeGradeAndGpa(totalObtained, totalFullMarks, scale);

      computed.push({
        examId,
        examTitle: exam.titleBn ?? exam.titleEn,
        academicYear: exam.academicYear,
        className: st?.className ?? exam.className,
        section: st?.section ?? list[0]?.section ?? "",
        studentId,
        studentNameBn: st?.nameBn ?? list[0]?.studentName ?? studentId,
        studentNameEn: st?.nameEn ?? "",
        roll: st?.roll ?? list[0]?.roll ?? "",
        totalObtained,
        totalFullMarks,
        percentage: overall.percent,
        gpa: avgGpa,
        overallGrade: failedAny ? "F" : overall.grade,
        passed: !failedAny,
        subjects,
        publishedAt: new Date(),
        publishedBy: user.username,
      });
    }
    computed.sort((a, b) => num(b.totalObtained) - num(a.totalObtained));
    computed.forEach((item, index) => {
      item.meritPosition = item.passed ? index + 1 : null;
    });
    await db.collection("published_results").deleteMany({ examId });
    for (const r of computed) {
      await db.collection("published_results").insertOne({ _id: randomUUID(), ...r } as unknown as never);
    }
    await db.collection("exams").updateOne({ _id: examId as unknown as never }, { $set: { status: "published", updatedAt: new Date() } });
    await logAudit(db, user, "publish", "exams", examId, `Published results for ${computed.length} students`);
    sendJson({ ok: true, publishedCount: computed.length });
    return true;
  }

  if (path === "/api/sms/marks" && method === "GET") {
    if (!hasPermission(user, "exams") && user.role !== "teacher") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const examId = url.searchParams.get("examId")?.trim();
    const subjectCode = url.searchParams.get("subjectCode")?.trim();
    const filter: Record<string, unknown> = {};
    if (examId) filter.examId = examId;
    if (subjectCode) filter.subjectCode = subjectCode;
    const items = await db.collection("marks").find(filter).sort({ roll: 1 }).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (path === "/api/sms/marks/bulk" && method === "POST") {
    if (!hasPermission(user, "exams") && user.role !== "teacher") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const examId = str(body.examId, 80);
    const subjectCode = str(body.subjectCode, 40);
    const subjectName = str(body.subjectName, 120);
    const fullMarks = Math.max(1, num(body.fullMarks, 100));
    const entries = Array.isArray(body.entries) ? body.entries : [];
    if (!examId || !subjectCode || !entries.length) {
      sendJson({ error: "Exam, subject and mark entries are required." }, 400);
      return true;
    }
    const exam = await db.collection("exams").findOne({ _id: examId as unknown as never });
    if (!exam) {
      sendJson({ error: "Exam not found." }, 404);
      return true;
    }
    if (user.role === "teacher" && (exam.status === "locked" || exam.status === "published")) {
      sendJson({ error: "This exam is locked or already published. Contact Admin to unlock." }, 403);
      return true;
    }
    const scale = Array.isArray(exam.gradingScale) ? exam.gradingScale : DEFAULT_GRADING_SCALE;
    let saved = 0;
    for (const raw of entries) {
      if (!raw || typeof raw !== "object") continue;
      const e = raw as Record<string, unknown>;
      const studentId = str(e.studentId, 60);
      if (!studentId) continue;
      const written = Math.max(0, num(e.written, 0));
      const mcq = Math.max(0, num(e.mcq, 0));
      const practical = Math.max(0, num(e.practical, 0));
      const continuous = Math.max(0, num(e.continuous, 0));
      const total = written + mcq + practical + continuous;
      const g = computeGradeAndGpa(total, fullMarks, scale);
      await db.collection("marks").updateOne(
        { examId, studentId, subjectCode },
        {
          $set: {
            examId,
            academicYear: exam.academicYear,
            className: exam.className,
            section: str(e.section, 30),
            studentId,
            studentName: str(e.studentName, 120),
            roll: str(e.roll, 20),
            subjectCode,
            subjectName: subjectName || subjectCode,
            written,
            mcq,
            practical,
            continuous,
            total,
            fullMarks,
            grade: g.grade,
            gpa: g.gpa,
            updatedBy: user.username,
            updatedAt: new Date(),
          },
          $setOnInsert: { _id: randomUUID(), enteredBy: user.username, createdAt: new Date() },
        },
        { upsert: true },
      );
      saved++;
    }
    await logAudit(db, user, "marks", "marks", examId, `Saved ${saved} marks for ${subjectName || subjectCode}`);
    sendJson({ ok: true, saved });
    return true;
  }

  if (path === "/api/sms/book-issues" && method === "GET") {
    if (!hasPermission(user, "library")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const items = await db.collection("book_issues").find({}).sort({ createdAt: -1 }).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (path === "/api/sms/book-issues" && method === "POST") {
    if (!hasPermission(user, "library")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const bookId = str(body.bookId, 60);
    const borrowerId = str(body.borrowerId, 60);
    const borrowerName = str(body.borrowerName, 120);
    const dueDate = str(body.dueDate, 30);
    if (!bookId || !borrowerId || !borrowerName || !dueDate) {
      sendJson({ error: "Book ID, borrower ID, name and due date are required." }, 400);
      return true;
    }
    const book = await db.collection("books").findOne({ bookId });
    if (!book) {
      sendJson({ error: "Book not found." }, 404);
      return true;
    }
    if (num(book.availableCopies, 0) < 1) {
      sendJson({ error: "No available copies left for this book." }, 409);
      return true;
    }
    await db.collection("books").updateOne({ _id: book._id }, { $inc: { availableCopies: -1 } });
    const doc = {
      _id: randomUUID(),
      bookId,
      bookTitle: book.title,
      borrowerType: str(body.borrowerType, 20) || "student",
      borrowerId,
      borrowerName,
      issueDate: str(body.issueDate, 30) || new Date().toISOString().slice(0, 10),
      dueDate,
      returnDate: "",
      status: "issued",
      fineAmount: 0,
      remarks: str(body.remarks, 300),
      issuedBy: user.username,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    await db.collection("book_issues").insertOne(doc as unknown as never);
    await logAudit(db, user, "issue", "library", bookId, `Issued "${book.title}" to ${borrowerName}`);
    sendJson({ ok: true, item: mapId(doc) }, 201);
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "book-issues" && parts[4] === "return" && method === "POST") {
    if (!hasPermission(user, "library")) {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const issueId = parts[3]!;
    const issue = await db.collection("book_issues").findOne({ _id: issueId as unknown as never });
    if (!issue) {
      sendJson({ error: "Issue record not found." }, 404);
      return true;
    }
    if (issue.status !== "issued") {
      sendJson({ error: "Book has already been returned or closed." }, 400);
      return true;
    }
    const body = await readBody();
    const status = ["returned", "lost", "damaged"].includes(str(body.status, 20)) ? str(body.status, 20) : "returned";
    const fineAmount = Math.max(0, num(body.fineAmount, 0));
    await db.collection("book_issues").updateOne(
      { _id: issueId as unknown as never },
      { $set: { status, returnDate: new Date().toISOString().slice(0, 10), fineAmount, remarks: str(body.remarks, 300), updatedAt: new Date() } },
    );
    if (status === "returned") {
      await db.collection("books").updateOne({ bookId: issue.bookId }, { $inc: { availableCopies: 1 } });
    }
    await logAudit(db, user, "return", "library", String(issue.bookId), `Marked book ${status} (fine: ${fineAmount})`);
    sendJson({ ok: true });
    return true;
  }

  if (path === "/api/sms/users" && method === "GET") {
    if (!hasPermission(user, "users") && user.role !== "superadmin") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const list = await db.collection("admin_users").find({}, { projection: { passwordHash: 0, passwordSalt: 0 } }).sort({ createdAt: -1 }).toArray();
    const filtered = user.role === "superadmin" ? list : list.filter((u) => !["superadmin", "admin"].includes(String(u.role)));
    sendJson({ users: filtered.map((u) => publicExtendedUser(u as unknown as AuthUserRecord)) });
    return true;
  }

  if (path === "/api/sms/users" && method === "POST") {
    if (!hasPermission(user, "users") && user.role !== "superadmin") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const body = await readBody();
    const username = str(body.username, 32);
    const password = typeof body.password === "string" ? body.password : "";
    const role = str(body.role, 20) as UserRole;
    if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username) || password.length < 8) {
      sendJson({ error: "Username (3-32 chars) and password (8+ chars) are required." }, 400);
      return true;
    }
    if (!["admin", "teacher", "student", "parent"].includes(role)) {
      sendJson({ error: "Invalid role specified." }, 400);
      return true;
    }
    if (role === "admin" && user.role !== "superadmin") {
      sendJson({ error: "Only Super Admin can create Admin accounts." }, 403);
      return true;
    }
    const usernameNormalized = username.toLowerCase();
    if (await db.collection("admin_users").findOne({ usernameNormalized })) {
      sendJson({ error: "Username already exists." }, 409);
      return true;
    }
    const { salt, passwordHash } = await createPasswordHash(password);
    const doc = {
      _id: randomUUID(),
      username,
      usernameNormalized,
      passwordSalt: salt,
      passwordHash,
      role,
      status: "active",
      displayName: str(body.displayName, 100) || username,
      permissions: arrStr(body.permissions),
      linkedTeacherId: str(body.linkedTeacherId, 60),
      linkedStudentId: str(body.linkedStudentId, 60),
      linkedStudentIds: arrStr(body.linkedStudentIds),
      phone: str(body.phone, 25),
      email: str(body.email, 120),
      createdAt: new Date(),
    };
    await db.collection("admin_users").insertOne(doc as unknown as never);
    await logAudit(db, user, "create", "users", doc._id, `Created ${role} user ${username}`);
    sendJson({ ok: true, user: publicExtendedUser(doc as unknown as AuthUserRecord) }, 201);
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts[2] === "users" && parts.length === 4) {
    if (!hasPermission(user, "users") && user.role !== "superadmin") {
      sendJson({ error: "Permission denied." }, 403);
      return true;
    }
    const targetId = parts[3]!;
    const target = await db.collection("admin_users").findOne({ _id: targetId as unknown as never });
    if (!target) {
      sendJson({ error: "User not found." }, 404);
      return true;
    }
    if (target.role === "superadmin") {
      sendJson({ error: "Super Admin account cannot be modified here." }, 403);
      return true;
    }
    if (target.role === "admin" && user.role !== "superadmin") {
      sendJson({ error: "Only Super Admin can modify Admin accounts." }, 403);
      return true;
    }
    if (method === "PATCH") {
      const body = await readBody();
      const update: Record<string, unknown> = { updatedAt: new Date() };
      if (body.status && ["active", "pending", "disabled"].includes(String(body.status))) update.status = body.status;
      if (body.role && ["admin", "teacher", "student", "parent"].includes(String(body.role))) {
        if (body.role === "admin" && user.role !== "superadmin") {
          sendJson({ error: "Only Super Admin can assign Admin role." }, 403);
          return true;
        }
        update.role = body.role;
      }
      if (body.displayName !== undefined) update.displayName = str(body.displayName, 100);
      if (body.permissions !== undefined) update.permissions = arrStr(body.permissions);
      if (body.linkedTeacherId !== undefined) update.linkedTeacherId = str(body.linkedTeacherId, 60);
      if (body.linkedStudentId !== undefined) update.linkedStudentId = str(body.linkedStudentId, 60);
      if (body.linkedStudentIds !== undefined) update.linkedStudentIds = arrStr(body.linkedStudentIds);
      if (typeof body.password === "string" && body.password.length >= 8) {
        const { salt, passwordHash } = await createPasswordHash(body.password);
        update.passwordSalt = salt;
        update.passwordHash = passwordHash;
      }
      await db.collection("admin_users").updateOne({ _id: targetId as unknown as never }, { $set: update });
      if (update.status === "disabled") await db.collection("admin_sessions").deleteMany({ userId: targetId });
      await logAudit(db, user, "update", "users", targetId, `Updated user ${target.username}`);
      sendJson({ ok: true });
      return true;
    }
    if (method === "DELETE") {
      await db.collection("admin_users").deleteOne({ _id: targetId as unknown as never });
      await db.collection("admin_sessions").deleteMany({ userId: targetId });
      await logAudit(db, user, "delete", "users", targetId, `Deleted user ${target.username}`);
      sendJson({ ok: true });
      return true;
    }
  }

  if (path === "/api/sms/audit-logs" && method === "GET") {
    if (user.role !== "superadmin") {
      sendJson({ error: "Super Admin access required." }, 403);
      return true;
    }
    const items = await db.collection("audit_logs").find({}).sort({ createdAt: -1 }).limit(200).toArray();
    sendJson({ items: items.map(mapId) });
    return true;
  }

  if (path === "/api/sms/backup" && method === "GET") {
    if (user.role !== "superadmin") {
      sendJson({ error: "Super Admin access required." }, 403);
      return true;
    }
    const names = [
      "alokdia_data",
      "students",
      "teachers",
      "guardians",
      "classes",
      "subjects",
      "admissions",
      "attendance",
      "exams",
      "marks",
      "published_results",
      "routines",
      "academic_events",
      "fee_structures",
      "payments",
      "books",
      "book_issues",
      "notifications",
      "inquiries",
      "alumni_registrations",
    ];
    const backup: Record<string, unknown> = { exportedAt: new Date().toISOString(), collections: {} };
    const colsObj = backup.collections as Record<string, unknown>;
    for (const n of names) {
      colsObj[n] = await db.collection(n).find({}).toArray();
    }
    await logAudit(db, user, "backup", "system", "full", "Exported full database backup");
    sendJson(backup);
    return true;
  }

  if (parts[0] === "api" && parts[1] === "sms" && parts.length >= 3) {
    const resource = parts[2]!;
    const spec = crudCollections[resource];
    if (spec) {
      if (!hasPermission(user, spec.perm)) {
        sendJson({ error: "Permission denied." }, 403);
        return true;
      }
      const col = db.collection(spec.col);
      if (parts.length === 3 && method === "GET") {
        const docs = await col.find({}).sort({ createdAt: -1 }).toArray();
        sendJson({ items: docs.map(mapId) });
        return true;
      }
      if (parts.length === 3 && method === "POST") {
        const body = await readBody();
        const rest = stripIds(body);
        if (spec.uniqueField) {
          const val = str(rest[spec.uniqueField], 80);
          if (!val) {
            sendJson({ error: `${spec.uniqueField} is required.` }, 400);
            return true;
          }
          if (await col.findOne({ [spec.uniqueField]: val })) {
            sendJson({ error: `${spec.uniqueField} "${val}" already exists.` }, 409);
            return true;
          }
        }
        const doc = { _id: randomUUID(), ...rest, createdAt: new Date(), updatedAt: new Date() };
        await col.insertOne(doc as unknown as never);
        await logAudit(db, user, "create", resource, doc._id, `Created record in ${resource}`);
        sendJson({ ok: true, item: mapId(doc) }, 201);
        return true;
      }
      if (parts.length === 4) {
        const id = parts[3]!;
        if (method === "PATCH" || method === "PUT") {
          const body = await readBody();
          const rest = stripIds(body);
          await col.updateOne({ _id: id as unknown as never }, { $set: { ...rest, updatedAt: new Date() } });
          await logAudit(db, user, "update", resource, id, `Updated record in ${resource}`);
          sendJson({ ok: true });
          return true;
        }
        if (method === "DELETE") {
          await col.deleteOne({ _id: id as unknown as never });
          await logAudit(db, user, "delete", resource, id, `Deleted record in ${resource}`);
          sendJson({ ok: true });
          return true;
        }
      }
    }
  }

  sendJson({ error: "SMS endpoint not found." }, 404);
  return true;
}
