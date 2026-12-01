import Joi from 'joi';
import bcrypt from 'bcryptjs';
import { Instructor } from '../models/Instructor.js';

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER — hardened against NoSQL injection
// =============================================================================
//
// Defense in depth:
//   1. express-mongo-sanitize (app.js) strips any `$`/`.`-prefixed keys from
//      req.body / req.query / req.params, so operators like $ne, $gt, $regex
//      and $where never reach this code.
//   2. Joi validates the SHAPE and TYPE of what is left: credentials must be
//      plain strings, and search accepts only an allow-list of fields.
//   3. The password is never part of the query: we look up by username only,
//      then compare with bcrypt against the stored hash.
//   4. Responses are built from an explicit allow-list of public fields, and
//      the schema marks secrets `select: false`.
// =============================================================================

// Only these fields ever leave the server.
const PUBLIC_FIELDS = 'name department role';

function publicProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(64).required(),
  password: Joi.string().min(1).max(128).required()
});

// A valid bcrypt hash used when the username does not exist, so a miss costs
// the same time as a wrong password (no username-enumeration timing oracle).
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 10);

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body);
    if (error) return res.status(400).json({ message: error.message });

    // Query by a validated string only; the password is NOT part of the filter.
    const instructor = await Instructor.findOne({ username: value.username }).select('+password');

    const ok = await bcrypt.compare(value.password, instructor ? instructor.password : DUMMY_HASH);
    if (!instructor || !ok) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

// Allow-list of searchable fields. Anything else in the query string is
// dropped (stripUnknown) rather than forwarded to MongoDB.
const searchSchema = Joi.object({
  name: Joi.string().trim().max(60),
  department: Joi.string().trim().max(60)
}).options({ stripUnknown: true });

// Treat user text as a literal, not as a regex pattern (prevents ReDoS and
// wildcard tricks like ".*").
function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// GET /api/instructors/search?name=Smith&department=Math
export async function searchInstructors(req, res, next) {
  try {
    const { value, error } = searchSchema.validate(req.query);
    if (error) return res.status(400).json({ message: error.message });

    // Build the filter ourselves from validated strings — never from req.query.
    const filter = {};
    if (value.name) filter.name = { $regex: escapeRegex(value.name), $options: 'i' };
    if (value.department) filter.department = value.department;

    const instructors = await Instructor.find(filter)
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}
